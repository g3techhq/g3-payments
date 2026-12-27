//! Store purchases on iOS and Android that give a license key.
//!
//! [`LicenseShop`] sells an app's one-time license through the phone's own
//! store, over g3-native-plugins' StoreKit and Play Billing. A purchase the
//! store reports is claimed at the license server
//! ([`LicenseClient::claim`]), which asks Apple or Google about it and
//! answers with a license key. The same purchase always gives the same key,
//! and the key works on the buyer's other devices like one bought on the web.
//!
//! The order never changes: claim the key, let the app save it, and only then
//! finish the purchase with the store. A failure at any step leaves the
//! purchase unfinished, so the store reports it again and nothing paid for is
//! lost. Google Play refunds a purchase that stays unfinished for three days.
//!
//! ```ignore
//! static SHOP: LazyLock<LicenseShop> =
//!     LazyLock::new(|| LicenseShop::new(LicenseClient::new(SERVER, "my-app"), PRODUCT_ID));
//!
//! // At launch, for as long as the app runs: purchases that settle later.
//! spawn(SHOP.listen(keep, |result| show(result)));
//! // The price, then the button.
//! let product = SHOP.product().await?;
//! let outcome = SHOP.buy(keep).await?;
//!
//! // Saves the key and activates it for this phone.
//! async fn keep(key: String) -> Result<(), String> { /* ... */ }
//! ```

use std::{future::Future, time::Duration};

use g3_native_plugins::InAppPurchases;
pub use g3_native_plugins::{Entitlement as StoreEntitlement, Product as StoreProduct};
use tokio::sync::Mutex;

use crate::{
    entitlements::Provider,
    license::{ClaimError, LicenseClient},
};

/// How long [`LicenseShop::listen`] waits before it tries a purchase again,
/// twice as long each time up to the longest.
const FIRST_RETRY: Duration = Duration::from_secs(30);
const LONGEST_RETRY: Duration = Duration::from_secs(60 * 60);

/// The phone's store, as [`LicenseShop`] uses it: g3-native-plugins'
/// [`InAppPurchases`], or a stand-in for tests.
pub trait PhoneStore: Send + Sync {
    /// The App Store or Google Play; `None` where there is no store.
    fn provider(&self) -> Option<Provider>;

    /// Connects, and starts listening for purchases. Safe to repeat.
    fn prepare(&self) -> Result<(), String>;

    fn products(
        &self,
        ids: &[String],
    ) -> impl Future<Output = Result<Vec<StoreProduct>, String>> + Send;

    /// Shows the purchase sheet, and answers with everything owned once it
    /// has settled.
    fn purchase(
        &self,
        product_id: &str,
    ) -> impl Future<Output = Result<Vec<StoreEntitlement>, String>> + Send;

    /// Everything owned, asked of the store again.
    fn restore(&self) -> impl Future<Output = Result<Vec<StoreEntitlement>, String>> + Send;

    /// Everything owned, the next time there is news.
    fn next_owned(&self) -> impl Future<Output = Result<Vec<StoreEntitlement>, String>> + Send;

    /// Tells the store that the purchase was delivered.
    fn finish(&self, transaction_id: &str) -> Result<(), String>;
}

impl PhoneStore for InAppPurchases {
    fn provider(&self) -> Option<Provider> {
        if cfg!(target_os = "ios") {
            Some(Provider::AppStore)
        } else if cfg!(target_os = "android") {
            Some(Provider::PlayStore)
        } else {
            None
        }
    }

    fn prepare(&self) -> Result<(), String> {
        InAppPurchases::prepare(self)
    }

    async fn products(&self, ids: &[String]) -> Result<Vec<StoreProduct>, String> {
        InAppPurchases::products(self, ids).await
    }

    async fn purchase(&self, product_id: &str) -> Result<Vec<StoreEntitlement>, String> {
        InAppPurchases::purchase(self, product_id, None).await
    }

    async fn restore(&self) -> Result<Vec<StoreEntitlement>, String> {
        InAppPurchases::restore(self).await
    }

    async fn next_owned(&self) -> Result<Vec<StoreEntitlement>, String> {
        self.next_entitlements().await
    }

    fn finish(&self, transaction_id: &str) -> Result<(), String> {
        InAppPurchases::finish(self, transaction_id, false)
    }
}

/// How buying or restoring ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Paid for. The app has kept this key; show it to the buyer, for their
    /// other devices.
    Licensed { key: String },
    /// Bought but not paid yet, such as cash to hand in at a shop. The key
    /// comes through [`LicenseShop::listen`] once it is. Google Play only: the
    /// App Store does not say that a purchase waits for a parent, and that
    /// reads as [`Nothing`](Self::Nothing) until it is approved.
    Pending,
    /// The sheet was closed, or nothing was bought before.
    Nothing,
}

/// Why buying or restoring failed, worded for the buyer. Nothing paid for is
/// lost: the store reports the purchase again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShopError {
    /// This device has no app store to buy from.
    NoStore,
    /// The store could not be asked, or refused. Its own words, for a log.
    Store(String),
    /// The license server gave no key for the purchase.
    Claim(ClaimError),
    /// The app could not keep the key, in the app's words.
    Keep(String),
}

impl ShopError {
    /// Whether the same purchase could go through later.
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::NoStore => false,
            Self::Store(_) | Self::Keep(_) => true,
            Self::Claim(error) => {
                matches!(error, ClaimError::Unavailable(_) | ClaimError::Invalid)
            }
        }
    }
}

impl std::fmt::Display for ShopError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoStore => f.write_str("There is no app store on this device to buy from."),
            Self::Store(_) => f.write_str("The store didn't answer. Try again in a minute."),
            Self::Claim(error) => error.fmt(f),
            Self::Keep(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for ShopError {}

/// Which purchases to go through with.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Take {
    /// What the buyer asked for: also one delivered before.
    Owned,
    /// Only what the store still waits for. A phone whose license was freed
    /// for another device must not take it back on its own.
    Undelivered,
}

/// One app's license, sold through the phone's store. Keep one for the whole
/// app, so that a purchase reported twice is not gone through twice at once.
pub struct LicenseShop<S = InAppPurchases> {
    store: S,
    client: LicenseClient,
    product_id: String,
    /// Held while a purchase is gone through; the transactions finished since
    /// the app started.
    finished: Mutex<Vec<String>>,
    first_retry: Duration,
}

impl LicenseShop {
    /// Sells `product_id`, the one-time product in App Store Connect or Play
    /// Console, with keys from `client`'s server.
    pub fn new(client: LicenseClient, product_id: impl Into<String>) -> Self {
        Self::with_store(InAppPurchases::new(), client, product_id)
    }
}

impl<S: PhoneStore> LicenseShop<S> {
    /// [`new`](LicenseShop::new) with another store, for tests.
    pub fn with_store(store: S, client: LicenseClient, product_id: impl Into<String>) -> Self {
        Self {
            store,
            client,
            product_id: product_id.into(),
            finished: Mutex::default(),
            first_retry: FIRST_RETRY,
        }
    }

    /// Whether this device has a store. An Android app installed outside
    /// Google Play says yes as well, so leave the shop out of such a build.
    pub fn is_open(&self) -> bool {
        self.store.provider().is_some()
    }

    /// The license as the store sells it, with its price in the buyer's
    /// currency. `None` when the store does not know the product, usually
    /// because it is not approved yet.
    pub async fn product(&self) -> Result<Option<StoreProduct>, ShopError> {
        self.prepared()?;
        let ids = [self.product_id.clone()];
        let products = self.store.products(&ids).await.map_err(ShopError::Store)?;
        Ok(products
            .into_iter()
            .find(|product| product.id == self.product_id))
    }

    /// Shows the store's purchase sheet, and sees a purchase through.
    ///
    /// `keep` gets the license key. It saves the key and activates it for
    /// this phone, and answers `Ok` once that is done, or with what to tell
    /// the buyer. The purchase is finished with the store only after an `Ok`.
    /// It can be called again with the same key. When the key is already on
    /// as many devices as it allows, save it and answer `Ok`: the purchase was
    /// delivered, and freeing a device is up to the buyer.
    pub async fn buy<F, Fut>(&self, keep: F) -> Result<Outcome, ShopError>
    where
        F: Fn(String) -> Fut + Send + Sync,
        Fut: Future<Output = Result<(), String>> + Send,
    {
        self.prepared()?;
        let owned = self.store.purchase(&self.product_id).await;
        self.settle(&owned.map_err(ShopError::Store)?, &keep, Take::Owned)
            .await
    }

    /// Looks for a license bought before with the same store account, on this
    /// phone or another. Put it behind a button: the App Store may ask for a
    /// password. `keep` is as in [`buy`](Self::buy).
    pub async fn restore<F, Fut>(&self, keep: F) -> Result<Outcome, ShopError>
    where
        F: Fn(String) -> Fut + Send + Sync,
        Fut: Future<Output = Result<(), String>> + Send,
    {
        self.prepared()?;
        let owned = self.store.restore().await;
        self.settle(&owned.map_err(ShopError::Store)?, &keep, Take::Owned)
            .await
    }

    /// Sees through what the store reports on its own: a purchase paid or
    /// approved later, and one that was cut off before it was delivered. Run
    /// it from the app's start, and only once: it never ends. `keep` is as in
    /// [`buy`](Self::buy); `tell` hears of a license, a pending purchase or a
    /// failure, and not of the retries that follow a failure.
    pub async fn listen<F, Fut>(&self, keep: F, tell: impl Fn(Result<Outcome, ShopError>) + Send)
    where
        F: Fn(String) -> Fut + Send + Sync,
        Fut: Future<Output = Result<(), String>> + Send,
    {
        if let Err(error) = self.prepared() {
            if error == ShopError::NoStore {
                return;
            }
            tell(Err(error));
        }
        // What failed and is tried again, now and then or when there is news.
        let mut failed: Option<Vec<StoreEntitlement>> = None;
        let mut wait = self.first_retry;
        loop {
            let news = match &failed {
                Some(_) => tokio::time::timeout(wait, self.store.next_owned())
                    .await
                    .ok(),
                None => Some(self.store.next_owned().await),
            };
            let owned = match news {
                Some(Ok(owned)) => {
                    wait = self.first_retry;
                    owned
                }
                Some(Err(_)) => {
                    // A store that fails at once is not asked in a tight loop.
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
                None => {
                    wait = (wait * 2).min(LONGEST_RETRY);
                    failed.clone().unwrap_or_default()
                }
            };
            let result = self.settle(&owned, &keep, Take::Undelivered).await;
            let again = result.as_ref().is_err_and(ShopError::is_retryable);
            let told = again && failed.is_some();
            failed = again.then_some(owned);
            if !told && result != Ok(Outcome::Nothing) {
                tell(result);
            }
        }
    }

    fn prepared(&self) -> Result<Provider, ShopError> {
        let provider = self.store.provider().ok_or(ShopError::NoStore)?;
        self.store.prepare().map_err(ShopError::Store)?;
        Ok(provider)
    }

    async fn settle<F, Fut>(
        &self,
        owned: &[StoreEntitlement],
        keep: &F,
        take: Take,
    ) -> Result<Outcome, ShopError>
    where
        F: Fn(String) -> Fut + Send + Sync,
        Fut: Future<Output = Result<(), String>> + Send,
    {
        let provider = self.store.provider().ok_or(ShopError::NoStore)?;
        let ours = || {
            owned
                .iter()
                .filter(|purchase| purchase.product_id == self.product_id)
        };
        let Some(purchase) = ours().find(|purchase| purchase.is_active) else {
            // Google Play lists a purchase that is not paid yet as inactive.
            let pending = provider == Provider::PlayStore && ours().next().is_some();
            return Ok(if pending {
                Outcome::Pending
            } else {
                Outcome::Nothing
            });
        };
        // One at a time: the store tells the listener about a purchase while
        // `buy` still sees to it.
        let mut finished = self.finished.lock().await;
        let undelivered = purchase.needs_finishing && !finished.contains(&purchase.transaction_id);
        if take == Take::Undelivered && !undelivered {
            return Ok(Outcome::Nothing);
        }
        let claimed = self.client.claim(
            provider,
            &purchase.product_id,
            &purchase.purchase_token,
            &purchase.transaction_id,
        );
        let key = match claimed.await {
            Ok(key) => key,
            Err(ClaimError::Pending) => return Ok(Outcome::Pending),
            Err(error) => return Err(ShopError::Claim(error)),
        };
        keep(key.clone()).await.map_err(ShopError::Keep)?;
        // Kept, so the buyer has what they paid for. A store that cannot be
        // told now reports the purchase again at the next start.
        if undelivered && self.store.finish(&purchase.transaction_id).is_ok() {
            finished.push(purchase.transaction_id.clone());
        }
        Ok(Outcome::Licensed { key })
    }
}

#[cfg(all(test, feature = "standalone"))]
mod tests {
    use std::{
        collections::VecDeque,
        sync::{
            Arc, Mutex as Shared,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use super::*;
    use crate::server::{
        license_keys::{routes, testing::sold_app},
        play::testing::Google,
    };

    const PRODUCT: &str = "com.example.tally.full";

    /// A phone's store that says what the test tells it to.
    #[derive(Clone, Default)]
    struct Phone {
        owned: Arc<Shared<Vec<StoreEntitlement>>>,
        news: Arc<Shared<VecDeque<Vec<StoreEntitlement>>>>,
        finished: Arc<Shared<Vec<String>>>,
    }

    impl PhoneStore for Phone {
        fn provider(&self) -> Option<Provider> {
            Some(Provider::PlayStore)
        }

        fn prepare(&self) -> Result<(), String> {
            Ok(())
        }

        async fn products(&self, ids: &[String]) -> Result<Vec<StoreProduct>, String> {
            let product = |id: &String| StoreProduct {
                id: id.clone(),
                display_price: "$10.00".into(),
                ..Default::default()
            };
            Ok(ids.iter().map(product).collect())
        }

        async fn purchase(&self, _: &str) -> Result<Vec<StoreEntitlement>, String> {
            Ok(self.owned.lock().unwrap().clone())
        }

        async fn restore(&self) -> Result<Vec<StoreEntitlement>, String> {
            Ok(self.owned.lock().unwrap().clone())
        }

        async fn next_owned(&self) -> Result<Vec<StoreEntitlement>, String> {
            loop {
                if let Some(batch) = self.news.lock().unwrap().pop_front() {
                    return Ok(batch);
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }

        fn finish(&self, transaction_id: &str) -> Result<(), String> {
            self.finished.lock().unwrap().push(transaction_id.into());
            Ok(())
        }
    }

    impl Phone {
        fn owns(purchase: StoreEntitlement) -> Self {
            let phone = Self::default();
            *phone.owned.lock().unwrap() = vec![purchase];
            phone
        }

        fn finished(&self) -> Vec<String> {
            self.finished.lock().unwrap().clone()
        }
    }

    fn bought(token: &str) -> StoreEntitlement {
        StoreEntitlement {
            product_id: PRODUCT.into(),
            transaction_id: token.into(),
            purchase_token: token.into(),
            is_active: true,
            needs_finishing: true,
            ..Default::default()
        }
    }

    /// The license server over a pretend Google, and a shop on `phone`.
    async fn shop(google: &Google, phone: &Phone) -> LicenseShop<Phone> {
        let apps = Arc::new([("tally".to_string(), sold_app(google))].into());
        let router = axum::Router::new().nest("/api/v1", routes(apps));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await });
        let client = LicenseClient::new(origin, "tally");
        let mut shop = LicenseShop::with_store(phone.clone(), client, PRODUCT);
        shop.first_retry = Duration::from_millis(5);
        shop
    }

    fn says(google: &Google, status: u16, state: i32) {
        *google.says.lock().unwrap() = (
            status,
            serde_json::json!({ "purchaseState": state, "orderId": "GPA.1" }),
        );
    }

    #[tokio::test]
    async fn a_purchase_gives_a_key_that_is_kept_before_the_store_is_told() {
        let google = Google::start().await;
        says(&google, 200, 0);
        let phone = Phone::owns(bought("one"));
        let shop = shop(&google, &phone).await;
        let price = shop.product().await.unwrap().unwrap().display_price;
        assert_eq!(price, "$10.00");

        let kept = Shared::new(Vec::new());
        let outcome = shop
            .buy(|key| {
                assert!(phone.finished().is_empty(), "finished before it was kept");
                kept.lock().unwrap().push(key);
                async { Ok(()) }
            })
            .await
            .unwrap();
        let key = kept.lock().unwrap()[0].clone();
        assert!(key.starts_with("TALLY-"));
        assert_eq!(outcome, Outcome::Licensed { key: key.clone() });
        assert_eq!(phone.finished(), ["one"]);

        // Another phone of the same buyer restores the same key. The store
        // needs no second finish.
        let mut held = bought("one");
        held.needs_finishing = false;
        *phone.owned.lock().unwrap() = vec![held];
        let restored = shop.restore(|_| async { Ok(()) }).await;
        assert_eq!(restored, Ok(Outcome::Licensed { key }));
        assert_eq!(phone.finished(), ["one"]);
    }

    #[tokio::test]
    async fn a_key_that_cannot_be_kept_leaves_the_purchase_for_a_retry() {
        let google = Google::start().await;
        says(&google, 200, 0);
        let phone = Phone::owns(bought("one"));
        let shop = shop(&google, &phone).await;
        let full = |_| async { Err("The phone is full.".to_string()) };
        let failed = shop.buy(full).await.unwrap_err();
        assert_eq!(failed.to_string(), "The phone is full.");
        assert!(failed.is_retryable() && phone.finished().is_empty());

        // The listener tries again until it can be, and says so once.
        phone.news.lock().unwrap().push_back(vec![bought("one")]);
        let tries = AtomicUsize::new(0);
        let told = Shared::new(Vec::new());
        let (done, licensed) = tokio::sync::oneshot::channel();
        let done = Shared::new(Some(done));
        let listening = shop.listen(
            |_| {
                let enough = tries.fetch_add(1, Ordering::SeqCst) == 3;
                async move { enough.then_some(()).ok_or_else(|| "Full.".to_string()) }
            },
            |result| {
                if let Ok(Outcome::Licensed { .. }) = &result {
                    done.lock().unwrap().take().unwrap().send(()).unwrap();
                }
                told.lock().unwrap().push(result.is_ok());
            },
        );
        tokio::select! {
            () = listening => unreachable!("the listener never ends"),
            finished = licensed => finished.unwrap(),
        }
        assert_eq!(tries.load(Ordering::SeqCst), 4);
        assert_eq!(*told.lock().unwrap(), [false, true]);
        assert_eq!(phone.finished(), ["one"]);
    }

    #[tokio::test]
    async fn a_server_that_is_away_never_finishes_a_purchase() {
        let phone = Phone::owns(bought("one"));
        let client = LicenseClient::new("http://127.0.0.1:9", "tally");
        let shop = LicenseShop::with_store(phone.clone(), client, PRODUCT);
        let failed = shop
            .buy(|_| async { panic!("there is no key to keep") })
            .await
            .unwrap_err();
        assert!(matches!(
            failed,
            ShopError::Claim(ClaimError::Unavailable(_))
        ));
        assert!(failed.is_retryable() && phone.finished().is_empty());
    }

    #[tokio::test]
    async fn unpaid_refunded_and_other_purchases_give_nothing() {
        let google = Google::start().await;
        let phone = Phone::default();
        let shop = shop(&google, &phone).await;
        let never = |_: String| async { panic!("nothing to keep") };
        assert_eq!(shop.buy(never).await, Ok(Outcome::Nothing), "sheet closed");

        let mut other = bought("one");
        other.product_id = "com.example.tally.tip".into();
        *phone.owned.lock().unwrap() = vec![other];
        assert_eq!(shop.restore(never).await, Ok(Outcome::Nothing));

        // Google Play on the phone says it is not paid.
        let mut unpaid = bought("one");
        (unpaid.is_active, unpaid.needs_finishing) = (false, false);
        *phone.owned.lock().unwrap() = vec![unpaid];
        assert_eq!(shop.buy(never).await, Ok(Outcome::Pending));

        // The phone says paid, Google's server does not agree.
        *phone.owned.lock().unwrap() = vec![bought("one")];
        says(&google, 200, 2);
        assert_eq!(shop.buy(never).await, Ok(Outcome::Pending));
        says(&google, 200, 1);
        assert_eq!(
            shop.buy(never).await,
            Err(ShopError::Claim(ClaimError::Revoked))
        );
        says(&google, 404, 0);
        assert_eq!(
            shop.buy(never).await,
            Err(ShopError::Claim(ClaimError::Invalid))
        );
        assert!(phone.finished().is_empty());
    }

    #[tokio::test]
    async fn a_delivered_purchase_is_not_taken_back_on_its_own() {
        let google = Google::start().await;
        says(&google, 200, 0);
        let phone = Phone::default();
        let shop = shop(&google, &phone).await;
        let mut held = bought("one");
        held.needs_finishing = false;
        let settled = shop
            .settle(
                &[held],
                &|_| async { panic!("the license was freed on this phone") },
                Take::Undelivered,
            )
            .await;
        assert_eq!(settled, Ok(Outcome::Nothing));
        assert!(google.asked().is_empty());
    }

    #[test]
    fn a_device_without_a_store_says_so() {
        let shop = LicenseShop::new(LicenseClient::new("https://x.example", "tally"), PRODUCT);
        if cfg!(not(any(target_os = "android", target_os = "ios"))) {
            assert!(!shop.is_open());
            assert_eq!(shop.prepared(), Err(ShopError::NoStore));
        }
    }

    /// The futures cross threads on a phone, where a hosted app's page asks
    /// for them over HTTP.
    #[test]
    fn everything_can_be_spawned() {
        fn spawnable<T: Send>(_: T) {}
        let shop = LicenseShop::new(LicenseClient::new("https://x.example", "tally"), PRODUCT);
        spawnable(shop.product());
        spawnable(shop.buy(|_| async { Ok(()) }));
        spawnable(shop.restore(|_| async { Ok(()) }));
        spawnable(shop.listen(|_| async { Ok(()) }, |_| {}));
    }
}
