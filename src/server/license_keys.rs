//! License keys: issuing a key for a paid checkout, activating it on a
//! limited number of machines, and signing the license file the app checks
//! offline.
//!
//! A key is the buyer's identity on the license server: the checkout is
//! made for the key (`client_reference_id`), so the [`Store`] holds the
//! purchase under the key, and a refund revokes it like any other purchase.
//! Activations are kept per key in [`Activations`].
//!
//! A purchase made in the App Store or Google Play gets its key afterwards:
//! [`LicenseApp::claim`] asks the store about the purchase and answers with
//! the key it is recorded under, always the same one for the same purchase.

use std::{collections::BTreeMap, future::Future, sync::Mutex};

use base64::{Engine, engine::general_purpose::STANDARD};
use ring::{
    hmac,
    signature::{Ed25519KeyPair, KeyPair},
};

use super::{
    Standing, VerifyError, now_unix,
    service::{PaymentsError, PaymentsService},
    store::{PurchaseRecord, Store, StoreError},
};
use crate::{
    entitlements::{EntitlementStatus, ProductKey, Provider, PurchaseProof},
    license::{
        client::wire,
        file::{CLAIMS_VERSION, LicenseClaims, key_id, normalize_key},
    },
};

/// Signs license files with an app's Ed25519 key.
pub struct LicenseSigner {
    pair: Ed25519KeyPair,
    public: String,
    /// Makes the keys of store purchases, from the same seed.
    purchases: hmac::Key,
}

impl std::fmt::Debug for LicenseSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LicenseSigner")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl LicenseSigner {
    /// From the 32-byte seed, base64 (what [`generate_seed`] prints).
    pub fn from_seed(seed: &str) -> Result<Self, String> {
        let bytes = STANDARD
            .decode(seed.trim())
            .map_err(|_| "the license signing key is not base64".to_string())?;
        let pair = Ed25519KeyPair::from_seed_unchecked(&bytes)
            .map_err(|_| "the license signing key must be 32 bytes".to_string())?;
        let public = STANDARD.encode(pair.public_key().as_ref());
        let purchases = hmac::Key::new(hmac::HMAC_SHA256, &bytes);
        Ok(Self {
            pair,
            public,
            purchases,
        })
    }

    /// The public key an app ships, base64.
    pub fn public_key(&self) -> &str {
        &self.public
    }

    /// The license key for a purchase made in an app store. It follows from
    /// the purchase and this app's seed, so two requests at once cannot make
    /// two keys for one purchase, and nobody without the seed can guess it.
    fn key_for(&self, app: &str, store: &str, purchase: &str) -> String {
        let message = format!("store purchase\n{app}\n{store}\n{purchase}");
        let tag = hmac::sign(&self.purchases, message.as_bytes());
        written_key(app, tag.as_ref())
    }

    /// The license file for `claims`.
    pub fn sign(&self, claims: &LicenseClaims) -> String {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let payload = claims.payload();
        let signature = self.pair.sign(payload.as_bytes());
        format!("{payload}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()))
    }
}

/// A new random signing seed, base64.
pub fn generate_seed() -> String {
    STANDARD.encode(random_bytes::<32>())
}

/// A new license key: the app's prefix and 100 random bits in four groups of
/// five Crockford base32 characters, such as `TALLY-8F3KQ-2M9XA-...`.
pub fn generate_key(prefix: &str) -> String {
    written_key(prefix, &random_bytes::<20>())
}

/// A key's written form, from five bits of each of the first 20 `bytes`.
fn written_key(prefix: &str, bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let chars: Vec<char> = bytes
        .iter()
        .take(20)
        .map(|byte| ALPHABET[(*byte & 31) as usize] as char)
        .collect();
    let groups: Vec<String> = chars
        .chunks(5)
        .take(4)
        .map(|g| g.iter().collect())
        .collect();
    format!("{}-{}", normalize_key(prefix), groups.join("-"))
}

fn random_bytes<const N: usize>() -> [u8; N] {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0u8; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .expect("system randomness");
    bytes
}

/// One machine a key is active on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Activation {
    pub machine: String,
    pub name: String,
    pub activated_at: i64,
}

/// What [`Activations::add`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Added {
    /// Newly added, or already there.
    Active,
    /// The key is active on `limit` other machines.
    Full,
}

/// Where a license server keeps activations, by [`key_id`].
pub trait Activations: Send + Sync {
    fn activations(
        &self,
        key_id: &str,
    ) -> impl Future<Output = Result<Vec<Activation>, StoreError>> + Send;

    /// Adds `activation` unless the key is on `limit` other machines. Adding
    /// a machine that is already there succeeds and changes nothing.
    fn add(
        &self,
        key_id: &str,
        activation: Activation,
        limit: u32,
    ) -> impl Future<Output = Result<Added, StoreError>> + Send;

    fn remove(
        &self,
        key_id: &str,
        machine: &str,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// Activations in memory, for tests.
#[derive(Debug, Default)]
pub struct MemoryActivations {
    keys: Mutex<BTreeMap<String, Vec<Activation>>>,
}

impl Activations for MemoryActivations {
    async fn activations(&self, key_id: &str) -> Result<Vec<Activation>, StoreError> {
        Ok(self
            .keys
            .lock()
            .expect("activations lock")
            .get(key_id)
            .cloned()
            .unwrap_or_default())
    }

    async fn add(
        &self,
        key_id: &str,
        activation: Activation,
        limit: u32,
    ) -> Result<Added, StoreError> {
        let mut keys = self.keys.lock().expect("activations lock");
        let machines = keys.entry(key_id.to_string()).or_default();
        if machines
            .iter()
            .any(|held| held.machine == activation.machine)
        {
            return Ok(Added::Active);
        }
        if machines.len() >= limit as usize {
            return Ok(Added::Full);
        }
        machines.push(activation);
        Ok(Added::Active)
    }

    async fn remove(&self, key_id: &str, machine: &str) -> Result<(), StoreError> {
        if let Some(machines) = self.keys.lock().expect("activations lock").get_mut(key_id) {
            machines.retain(|held| held.machine != machine);
        }
        Ok(())
    }
}

/// Why a license request was refused. Each maps to a [`wire`] error code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// No paid purchase for this key (yet).
    UnknownKey,
    Revoked,
    MachineLimit(u32),
    BadRequest,
    Unavailable(String),
}

impl Refusal {
    /// The HTTP status and JSON body to answer with.
    pub fn answer(&self) -> (u16, wire::ErrorResponse) {
        let (status, error, limit) = match self {
            Self::UnknownKey => (404, wire::UNKNOWN_KEY, None),
            Self::Revoked => (403, wire::REVOKED, None),
            Self::MachineLimit(limit) => (409, wire::MACHINE_LIMIT, Some(*limit)),
            Self::BadRequest => (400, wire::BAD_REQUEST, None),
            Self::Unavailable(_) => (503, "unavailable", None),
        };
        (
            status,
            wire::ErrorResponse {
                error: error.into(),
                limit,
            },
        )
    }
}

impl From<StoreError> for Refusal {
    fn from(error: StoreError) -> Self {
        Self::Unavailable(error.to_string())
    }
}

/// Why a store purchase got no key. Each maps to a [`wire`] error code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimRefusal {
    /// This server does not sell the app in that store.
    NotSoldHere,
    /// A purchase of something else than the app's license.
    WrongProduct,
    /// The store does not confirm the purchase: malformed, made up, or
    /// another app's.
    InvalidPurchase,
    /// Not paid yet.
    NotPaid,
    /// Refunded or revoked.
    Revoked,
    /// The store, the database or this server's store settings failed. Worth
    /// trying again.
    Unavailable(String),
}

impl ClaimRefusal {
    /// The HTTP status and JSON body to answer with.
    pub fn answer(&self) -> (u16, wire::ErrorResponse) {
        let (status, error) = match self {
            Self::NotSoldHere => (404, wire::NOT_SOLD_HERE),
            Self::WrongProduct => (400, wire::WRONG_PRODUCT),
            Self::InvalidPurchase => (400, wire::INVALID_PURCHASE),
            Self::NotPaid => (409, wire::NOT_PAID),
            Self::Revoked => (403, wire::REVOKED),
            Self::Unavailable(_) => (503, "unavailable"),
        };
        (
            status,
            wire::ErrorResponse {
                error: error.into(),
                limit: None,
            },
        )
    }
}

impl From<StoreError> for ClaimRefusal {
    fn from(error: StoreError) -> Self {
        Self::Unavailable(error.to_string())
    }
}

impl From<PaymentsError> for ClaimRefusal {
    fn from(error: PaymentsError) -> Self {
        match error {
            PaymentsError::NotConfigured(_) => Self::NotSoldHere,
            PaymentsError::Verify(VerifyError::UnknownProduct) => Self::WrongProduct,
            PaymentsError::Verify(
                VerifyError::InvalidProof | VerifyError::NotFound | VerifyError::Rejected,
            ) => Self::InvalidPurchase,
            error => Self::Unavailable(error.to_string()),
        }
    }
}

/// One app on a license server.
pub struct LicenseApp<S, A> {
    /// The app's id in URLs and license files, such as `tally`.
    pub id: String,
    /// Its name on the buy and thanks pages.
    pub name: String,
    /// The one product a key buys.
    pub product: ProductKey,
    /// How many machines one key may be active on.
    pub machine_limit: u32,
    pub signer: LicenseSigner,
    pub service: PaymentsService<S>,
    pub activations: A,
}

impl<S: Store, A: Activations> LicenseApp<S, A> {
    /// Whether the key's purchase stands: `Ok(true)` paid, `Ok(false)`
    /// revoked, `UnknownKey` with no purchase.
    async fn paid(&self, key: &str) -> Result<bool, Refusal> {
        let snapshot = self.service.store().snapshot(key).await?;
        match snapshot.items.get(&self.product) {
            Some(item) if item.status == EntitlementStatus::Active => Ok(true),
            Some(_) => Ok(false),
            None => Err(Refusal::UnknownKey),
        }
    }

    /// The key for a purchase made in an app store, once the store confirms
    /// it. The purchase is recorded under the key, so the key activates like
    /// a bought one and a refund revokes it. Asked again, for the same
    /// purchase from any phone, the answer is the same key.
    pub async fn claim(&self, request: &wire::ClaimRequest) -> Result<String, ClaimRefusal> {
        let sold = self.service.catalog().get(&self.product);
        let (store, product_id) = match request.store {
            Provider::AppStore => (
                "app_store",
                sold.and_then(|sold| sold.app_store_id.as_ref()),
            ),
            Provider::PlayStore => ("play_store", sold.and_then(|sold| sold.play_id.as_ref())),
            _ => return Err(ClaimRefusal::NotSoldHere),
        };
        match product_id {
            None => return Err(ClaimRefusal::NotSoldHere),
            Some(id) if *id != request.product_id => return Err(ClaimRefusal::WrongProduct),
            Some(_) => {}
        }
        let proof = PurchaseProof {
            provider: request.store,
            product: self.product.clone(),
            token: request.token.clone(),
            transaction_id: request.transaction_id.clone(),
        };
        let found = self.service.one_time_purchase(&proof).await?;
        let (purchase, now) = (found.purchase, now_unix());
        let mut held = None;
        for id in std::iter::once(&purchase.id).chain(&purchase.aliases) {
            if held.is_none() {
                held = self.service.store().owner_of(request.store, id).await?;
            }
        }
        match found.standing {
            Standing::Paid => {}
            Standing::Pending => return Err(ClaimRefusal::NotPaid),
            Standing::Refunded => {
                // In case the store's own notification never came.
                if held.is_some() {
                    self.service
                        .store()
                        .update(
                            request.store,
                            &purchase.id,
                            EntitlementStatus::Revoked,
                            None,
                            now,
                        )
                        .await?;
                }
                return Err(ClaimRefusal::Revoked);
            }
        }
        let first = held.is_none();
        let key = held.unwrap_or_else(|| self.signer.key_for(&self.id, store, &purchase.id));
        let recorded = self
            .service
            .store()
            .record(
                &key,
                PurchaseRecord {
                    provider: request.store,
                    product: self.product.clone(),
                    id: purchase.id.clone(),
                    aliases: purchase.aliases,
                    status: EntitlementStatus::Active,
                    expires_at_unix: None,
                    event_created: now,
                },
            )
            .await;
        match recorded {
            Ok(()) => Ok(key),
            // Another request may have recorded it in the same moment: its
            // key is the purchase's key.
            Err(error) if first => self
                .service
                .store()
                .owner_of(request.store, &purchase.id)
                .await?
                .ok_or_else(|| error.into()),
            Err(error) => Err(error.into()),
        }
    }

    /// Activates a key on a machine and signs its license file.
    pub async fn activate(&self, request: &wire::ActivateRequest) -> Result<String, Refusal> {
        let key = normalize_key(&request.key);
        let machine = request.machine.trim();
        if key.is_empty() || machine.is_empty() || machine.len() > 128 {
            return Err(Refusal::BadRequest);
        }
        if !self.paid(&key).await? {
            return Err(Refusal::Revoked);
        }
        let id = key_id(&key);
        let activation = Activation {
            machine: machine.to_string(),
            name: request.machine_name.chars().take(100).collect(),
            activated_at: now_unix(),
        };
        if self
            .activations
            .add(&id, activation, self.machine_limit)
            .await?
            == Added::Full
        {
            return Err(Refusal::MachineLimit(self.machine_limit));
        }
        Ok(self.signer.sign(&LicenseClaims {
            v: CLAIMS_VERSION,
            app: self.id.clone(),
            product: self.product.clone(),
            key_id: id,
            machine: machine.to_string(),
            issued_at: now_unix(),
        }))
    }

    /// `active` while the purchase stands and the machine is activated;
    /// `revoked` after a refund or once the machine was deactivated.
    pub async fn check(&self, request: &wire::MachineRequest) -> Result<&'static str, Refusal> {
        let key = normalize_key(&request.key);
        if !self.paid(&key).await? {
            return Ok("revoked");
        }
        let machines = self.activations.activations(&key_id(&key)).await?;
        Ok(
            if machines.iter().any(|held| held.machine == request.machine) {
                "active"
            } else {
                "revoked"
            },
        )
    }

    /// Frees a machine's activation.
    pub async fn deactivate(&self, request: &wire::MachineRequest) -> Result<(), Refusal> {
        let key = normalize_key(&request.key);
        self.paid(&key).await?;
        self.activations
            .remove(&key_id(&key), &request.machine)
            .await?;
        Ok(())
    }
}

/// The license routes for several apps, to mount under `/api/v1`:
/// `POST /apps/{app}/licenses/{activate,check,deactivate,claim}`.
pub fn routes<S: Store + 'static, A: Activations + 'static>(
    apps: std::sync::Arc<BTreeMap<String, LicenseApp<S, A>>>,
) -> axum::Router {
    use axum::{
        Json, Router,
        extract::{Path, State},
        http::StatusCode,
        response::{IntoResponse, Response},
        routing::post,
    };
    type Apps<S, A> = std::sync::Arc<BTreeMap<String, LicenseApp<S, A>>>;

    fn refused((status, body): (u16, wire::ErrorResponse)) -> Response {
        (
            StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            Json(body),
        )
            .into_response()
    }

    async fn activate<S: Store + 'static, A: Activations + 'static>(
        State(apps): State<Apps<S, A>>,
        Path(app): Path<String>,
        Json(request): Json<wire::ActivateRequest>,
    ) -> Response {
        let Some(app) = apps.get(&app) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        match app.activate(&request).await {
            Ok(license) => Json(wire::ActivateResponse { license }).into_response(),
            Err(refusal) => refused(refusal.answer()),
        }
    }

    async fn claim<S: Store + 'static, A: Activations + 'static>(
        State(apps): State<Apps<S, A>>,
        Path(app): Path<String>,
        Json(request): Json<wire::ClaimRequest>,
    ) -> Response {
        let Some(app) = apps.get(&app) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        match app.claim(&request).await {
            Ok(key) => Json(wire::ClaimResponse { key }).into_response(),
            Err(refusal) => {
                // Somebody paid and got nothing: say why, never with what.
                tracing::warn!(app = %app.id, store = ?request.store, ?refusal, "claim_refused");
                refused(refusal.answer())
            }
        }
    }

    async fn check<S: Store + 'static, A: Activations + 'static>(
        State(apps): State<Apps<S, A>>,
        Path(app): Path<String>,
        Json(request): Json<wire::MachineRequest>,
    ) -> Response {
        let Some(app) = apps.get(&app) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        match app.check(&request).await {
            Ok(status) => Json(wire::CheckResponse {
                status: status.into(),
            })
            .into_response(),
            Err(refusal) => refused(refusal.answer()),
        }
    }

    async fn deactivate<S: Store + 'static, A: Activations + 'static>(
        State(apps): State<Apps<S, A>>,
        Path(app): Path<String>,
        Json(request): Json<wire::MachineRequest>,
    ) -> Response {
        let Some(app) = apps.get(&app) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        match app.deactivate(&request).await {
            Ok(()) => Json(serde_json::json!({})).into_response(),
            Err(refusal) => refused(refusal.answer()),
        }
    }

    Router::new()
        .route("/apps/{app}/licenses/activate", post(activate::<S, A>))
        .route("/apps/{app}/licenses/check", post(check::<S, A>))
        .route("/apps/{app}/licenses/deactivate", post(deactivate::<S, A>))
        .route("/apps/{app}/licenses/claim", post(claim::<S, A>))
        .with_state(apps)
}

/// An app that is sold in Google Play too, for this crate's tests.
#[cfg(all(test, feature = "play"))]
pub(crate) mod testing {
    use super::*;
    use crate::{
        catalog::{Catalog, CatalogProduct, PurchaseKind},
        server::{play::testing::Google, store::MemoryStore},
    };

    pub(crate) fn sold_app(google: &Google) -> LicenseApp<MemoryStore, MemoryActivations> {
        let sold = CatalogProduct::new("tally_full", PurchaseKind::OneTime)
            .stripe_price("price_tally")
            .store_id("com.example.tally.full");
        let catalog = Catalog::new(vec![sold]).unwrap();
        LicenseApp {
            id: "tally".into(),
            name: "Tally".into(),
            product: ProductKey::new("tally_full"),
            machine_limit: 2,
            signer: LicenseSigner::from_seed(&STANDARD.encode([7u8; 32])).unwrap(),
            service: PaymentsService::new(catalog, MemoryStore::default())
                .with_play(google.client()),
            activations: MemoryActivations::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        catalog::{Catalog, CatalogProduct, PurchaseKind},
        entitlements::Provider,
        server::store::{MemoryStore, PurchaseRecord},
    };

    fn app(limit: u32) -> LicenseApp<MemoryStore, MemoryActivations> {
        let catalog = Catalog::new(vec![
            CatalogProduct::new("tally_full", PurchaseKind::OneTime).stripe_price("price_tally"),
        ])
        .unwrap();
        LicenseApp {
            id: "tally".into(),
            name: "Tally".into(),
            product: ProductKey::new("tally_full"),
            machine_limit: limit,
            signer: LicenseSigner::from_seed(&STANDARD.encode([7u8; 32])).unwrap(),
            service: PaymentsService::new(catalog, MemoryStore::default()),
            activations: MemoryActivations::default(),
        }
    }

    async fn pay(app: &LicenseApp<MemoryStore, MemoryActivations>, key: &str) {
        app.service
            .store()
            .record(
                key,
                PurchaseRecord {
                    provider: Provider::Stripe,
                    product: ProductKey::new("tally_full"),
                    id: format!("pi_{key}"),
                    aliases: Vec::new(),
                    status: EntitlementStatus::Active,
                    expires_at_unix: None,
                    event_created: 10,
                },
            )
            .await
            .unwrap();
    }

    fn activation(key: &str, machine: &str) -> wire::ActivateRequest {
        wire::ActivateRequest {
            key: key.into(),
            machine: machine.into(),
            machine_name: "PC".into(),
        }
    }

    fn machine(key: &str, machine: &str) -> wire::MachineRequest {
        wire::MachineRequest {
            key: key.into(),
            machine: machine.into(),
        }
    }

    #[test]
    fn keys_carry_the_prefix_and_never_repeat() {
        let key = generate_key("tally");
        assert!(key.starts_with("TALLY-"));
        assert_eq!(key.len(), "TALLY-".len() + 4 * 5 + 3);
        assert_ne!(key, generate_key("tally"));
        assert_eq!(normalize_key(&key), key);
    }

    #[tokio::test]
    async fn a_paid_key_activates_and_its_license_verifies_offline() {
        let app = app(2);
        let key = generate_key("tally");
        assert_eq!(
            app.activate(&activation(&key, "m1")).await,
            Err(Refusal::UnknownKey)
        );
        pay(&app, &key).await;

        let file = app
            .activate(&activation(&key.to_lowercase(), "m1"))
            .await
            .unwrap();
        let claims = LicenseClaims::verify(&file, app.signer.public_key(), "tally", "m1").unwrap();
        assert_eq!(claims.key_id, key_id(&key));
        assert_eq!(claims.product, ProductKey::new("tally_full"));
        assert_eq!(app.check(&machine(&key, "m1")).await, Ok("active"));
    }

    #[tokio::test]
    async fn a_key_stops_at_its_machine_limit_until_one_is_deactivated() {
        let app = app(2);
        let key = generate_key("tally");
        pay(&app, &key).await;
        app.activate(&activation(&key, "m1")).await.unwrap();
        app.activate(&activation(&key, "m2")).await.unwrap();
        // The same machine again is not a new activation.
        app.activate(&activation(&key, "m1")).await.unwrap();
        assert_eq!(
            app.activate(&activation(&key, "m3")).await,
            Err(Refusal::MachineLimit(2))
        );

        app.deactivate(&machine(&key, "m2")).await.unwrap();
        assert_eq!(app.check(&machine(&key, "m2")).await, Ok("revoked"));
        app.activate(&activation(&key, "m3")).await.unwrap();
    }

    #[tokio::test]
    async fn a_refund_revokes_the_key_everywhere() {
        let app = app(3);
        let key = generate_key("tally");
        pay(&app, &key).await;
        app.activate(&activation(&key, "m1")).await.unwrap();
        app.service
            .store()
            .update(
                Provider::Stripe,
                &format!("pi_{key}"),
                EntitlementStatus::Revoked,
                None,
                20,
            )
            .await
            .unwrap();
        assert_eq!(app.check(&machine(&key, "m1")).await, Ok("revoked"));
        assert_eq!(
            app.activate(&activation(&key, "m2")).await,
            Err(Refusal::Revoked)
        );
    }

    #[test]
    fn refusals_answer_with_their_wire_codes() {
        assert_eq!(Refusal::UnknownKey.answer().0, 404);
        let (status, body) = Refusal::MachineLimit(3).answer();
        assert_eq!(
            (status, body.error.as_str(), body.limit),
            (409, wire::MACHINE_LIMIT, Some(3))
        );
    }

    #[tokio::test]
    async fn an_app_sold_only_on_the_web_gives_no_key_for_a_store_purchase() {
        let app = app(2);
        for store in [Provider::AppStore, Provider::PlayStore, Provider::Stripe] {
            let request = wire::ClaimRequest {
                store,
                product_id: "tally_full".into(),
                token: "one".into(),
                transaction_id: "one".into(),
            };
            let refusal = app.claim(&request).await.unwrap_err();
            assert_eq!(refusal, ClaimRefusal::NotSoldHere);
            let (status, body) = refusal.answer();
            assert_eq!((status, body.error.as_str()), (404, wire::NOT_SOLD_HERE));
        }
    }

    #[test]
    fn a_store_purchase_has_one_key_that_says_nothing_about_it() {
        let signer = |seed: u8| LicenseSigner::from_seed(&STANDARD.encode([seed; 32])).unwrap();
        let key = signer(7).key_for("tally", "play_store", "one");
        assert_eq!(key, signer(7).key_for("tally", "play_store", "one"));
        assert_eq!(key.len(), generate_key("tally").len());
        assert_eq!(normalize_key(&key), key);
        for other in [
            signer(8).key_for("tally", "play_store", "one"),
            signer(7).key_for("skicut", "play_store", "one"),
            signer(7).key_for("tally", "app_store", "one"),
            signer(7).key_for("tally", "play_store", "two"),
        ] {
            assert_ne!(key[key.len() - 23..], other[other.len() - 23..]);
        }
    }

    #[cfg(feature = "play")]
    mod google_play {
        use super::{super::testing::sold_app, *};
        use crate::server::{
            play::testing::{Google, push},
            service::WebhookOutcome,
        };

        const PRODUCT: &str = "com.example.tally.full";

        fn claim(token: &str) -> wire::ClaimRequest {
            wire::ClaimRequest {
                store: Provider::PlayStore,
                product_id: PRODUCT.into(),
                token: token.into(),
                transaction_id: token.into(),
            }
        }

        /// 0 bought, 1 cancelled or refunded, 2 not paid yet.
        fn says(google: &Google, state: i32) {
            *google.says.lock().unwrap() = (
                200,
                serde_json::json!({ "purchaseState": state, "orderId": "GPA.1" }),
            );
        }

        fn voided(token: &str) -> Vec<u8> {
            push(serde_json::json!({
                "packageName": "com.example.game",
                "voidedPurchaseNotification": { "purchaseToken": token, "orderId": "GPA.1", "productType": 2, "refundType": 1 }
            }))
        }

        #[tokio::test]
        async fn a_purchase_gives_the_same_key_each_time_and_it_activates() {
            let google = Google::start().await;
            says(&google, 0);
            let app = sold_app(&google);
            let key = app.claim(&claim("one")).await.unwrap();
            assert_eq!(app.claim(&claim("one")).await, Ok(key.clone()));
            assert_eq!(
                google.asked()[0],
                format!(
                    "GET /androidpublisher/v3/applications/com.example.game/purchases/products/{PRODUCT}/tokens/one"
                )
            );
            app.activate(&activation(&key, "phone")).await.unwrap();
            app.activate(&activation(&key, "laptop")).await.unwrap();
            assert_eq!(
                app.activate(&activation(&key, "tablet")).await,
                Err(Refusal::MachineLimit(2))
            );

            let snapshot = app.service.store().snapshot(&key).await.unwrap();
            let item = &snapshot.items[&app.product];
            assert_eq!(item.provider, Provider::PlayStore);

            // Another purchase, another key.
            *google.says.lock().unwrap() = (
                200,
                serde_json::json!({ "purchaseState": 0, "orderId": "GPA.2" }),
            );
            assert_ne!(app.claim(&claim("two")).await, Ok(key));
        }

        #[tokio::test]
        async fn a_key_the_purchase_already_has_is_kept() {
            let google = Google::start().await;
            says(&google, 0);
            let app = sold_app(&google);
            let record = PurchaseRecord {
                provider: Provider::PlayStore,
                product: app.product.clone(),
                id: "one".into(),
                aliases: Vec::new(),
                status: EntitlementStatus::Active,
                expires_at_unix: None,
                event_created: 1,
            };
            let store = app.service.store();
            store.record("TALLY-FROM-SUPPORT", record).await.unwrap();
            assert_eq!(
                app.claim(&claim("one")).await,
                Ok("TALLY-FROM-SUPPORT".into())
            );
        }

        #[tokio::test]
        async fn two_claims_at_once_give_one_key() {
            let google = Google::start().await;
            says(&google, 0);
            let app = sold_app(&google);
            let request = claim("one");
            let (first, second) = tokio::join!(app.claim(&request), app.claim(&request));
            assert_eq!(first.unwrap(), second.unwrap());
        }

        #[tokio::test]
        async fn what_google_does_not_confirm_gets_no_key() {
            let google = Google::start().await;
            let app = sold_app(&google);
            let mut other = claim("one");
            other.product_id = "com.example.tally.tip".into();
            assert_eq!(app.claim(&other).await, Err(ClaimRefusal::WrongProduct));
            assert!(google.asked().is_empty());

            // Google knows no such purchase in this app's package.
            let refused = app.claim(&claim("one")).await;
            assert_eq!(refused, Err(ClaimRefusal::InvalidPurchase));
            says(&google, 2);
            let unpaid = app.claim(&claim("one")).await;
            assert_eq!(unpaid, Err(ClaimRefusal::NotPaid));
            says(&google, 1);
            let refunded = app.claim(&claim("one")).await;
            assert_eq!(refunded, Err(ClaimRefusal::Revoked));
            *google.says.lock().unwrap() = (500, serde_json::json!({}));
            assert!(matches!(
                app.claim(&claim("one")).await,
                Err(ClaimRefusal::Unavailable(_))
            ));
            let nobody = app.service.store();
            assert_eq!(nobody.owner_of(Provider::PlayStore, "one").await, Ok(None));
        }

        #[tokio::test]
        async fn a_refund_revokes_the_key_and_a_claim_notices_one_that_was_missed() {
            let google = Google::start().await;
            says(&google, 0);
            let app = sold_app(&google);
            let key = app.claim(&claim("one")).await.unwrap();
            app.activate(&activation(&key, "phone")).await.unwrap();

            // Refunded, but the buyer may keep it: Google still says bought.
            let told = |body: Vec<u8>| {
                let service = &app.service;
                async move { service.handle_play_notification("our-secret", &body).await }
            };
            assert_eq!(
                told(voided("one")).await,
                Ok(WebhookOutcome::Ignored("still_bought"))
            );
            assert_eq!(app.check(&machine(&key, "phone")).await, Ok("active"));

            says(&google, 1);
            assert_eq!(told(voided("one")).await, Ok(WebhookOutcome::Handled));
            assert_eq!(app.check(&machine(&key, "phone")).await, Ok("revoked"));
            assert_eq!(told(voided("two")).await, Ok(WebhookOutcome::Unlinked));

            let another = |state: i32| {
                *google.says.lock().unwrap() = (
                    200,
                    serde_json::json!({ "purchaseState": state, "orderId": "GPA.2" }),
                );
            };
            another(0);
            let missed = app.claim(&claim("two")).await.unwrap();
            assert_ne!(missed, key);
            another(1);
            let refused = app.claim(&claim("two")).await;
            assert_eq!(refused, Err(ClaimRefusal::Revoked));
            assert_eq!(
                app.activate(&activation(&missed, "phone")).await,
                Err(Refusal::Revoked)
            );
        }
    }
}
