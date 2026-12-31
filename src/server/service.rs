//! [`PaymentsService`]: the providers an app uses, its catalog and its
//! [`Store`], tied together.
//!
//! An app builds one at startup and calls it from its own server functions
//! (verifying a store purchase, starting a checkout) with its own user, and
//! mounts [`routes`](super::routes) for the webhooks that need no session.

use super::{
    StorePurchase, VerifiedPurchase, VerifyError, now_unix,
    store::{PurchaseRecord, Store, StoreError},
};
#[cfg(feature = "play")]
use crate::catalog::PurchaseKind;
use crate::{
    catalog::Catalog,
    entitlements::{Entitlement, EntitlementSnapshot, EntitlementStatus, Provider, PurchaseProof},
};

#[cfg(feature = "app-store")]
use super::app_store::{AppStoreClient, AppStorePurchase, NotificationAction};
#[cfg(feature = "play")]
use super::{
    Standing,
    play::{self, PlayClient, PlaySubscription},
};
#[cfg(feature = "stripe")]
use super::{
    store::SubscriptionChange,
    stripe::{CheckoutRequest, CheckoutSession, Event, StripeAction, StripeClient, route_event},
};

/// Why a request to the service failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaymentsError {
    Verify(VerifyError),
    Store(StoreError),
    /// The purchase was made by, or is claimed by, another account. Sign in
    /// to that account, or ask support to review it.
    NeedsOriginalAccount,
    /// The service has no client for this provider.
    NotConfigured(Provider),
}

impl PaymentsError {
    /// Whether retrying the same request later could succeed.
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Verify(error) => error.is_retryable(),
            Self::Store(StoreError::Unavailable(_)) => true,
            _ => false,
        }
    }
}

impl std::fmt::Display for PaymentsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Verify(error) => error.fmt(f),
            Self::Store(error) => error.fmt(f),
            Self::NeedsOriginalAccount => f.write_str("purchase_needs_original_account"),
            Self::NotConfigured(provider) => write!(f, "provider_not_configured: {provider:?}"),
        }
    }
}

impl std::error::Error for PaymentsError {}

impl From<VerifyError> for PaymentsError {
    fn from(error: VerifyError) -> Self {
        Self::Verify(error)
    }
}

impl From<StoreError> for PaymentsError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::ClaimedByAnother => Self::NeedsOriginalAccount,
            error => Self::Store(error),
        }
    }
}

/// What handling a webhook or notification did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebhookOutcome {
    /// Stored.
    Handled,
    /// Already handled once.
    Duplicate,
    /// Nothing to do, and why.
    Ignored(&'static str),
    /// About a purchase no account has claimed yet. Its own verification
    /// will store it.
    Unlinked,
    /// About a purchase another account holds. Retrying cannot help; worth
    /// logging for support.
    Conflict,
}

/// Why a webhook or notification was not handled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WebhookFailure {
    /// It did not verify, or could not be read: answer 400.
    Rejected,
    /// The provider, the store or the configuration failed: answer 500, so
    /// the provider sends it again.
    Retry(String),
}

impl From<StoreError> for WebhookFailure {
    fn from(error: StoreError) -> Self {
        Self::Retry(error.to_string())
    }
}

/// An app's payments.
pub struct PaymentsService<S> {
    catalog: Catalog,
    store: S,
    #[cfg(feature = "stripe")]
    stripe: Option<StripeClient>,
    #[cfg(feature = "app-store")]
    app_store: Option<AppStoreClient>,
    #[cfg(feature = "play")]
    play: Option<PlayClient>,
}

impl<S: Store> PaymentsService<S> {
    pub fn new(catalog: Catalog, store: S) -> Self {
        Self {
            catalog,
            store,
            #[cfg(feature = "stripe")]
            stripe: None,
            #[cfg(feature = "app-store")]
            app_store: None,
            #[cfg(feature = "play")]
            play: None,
        }
    }

    #[cfg(feature = "stripe")]
    pub fn with_stripe(mut self, client: StripeClient) -> Self {
        self.stripe = Some(client);
        self
    }

    #[cfg(feature = "app-store")]
    pub fn with_app_store(mut self, client: AppStoreClient) -> Self {
        self.app_store = Some(client);
        self
    }

    #[cfg(feature = "play")]
    pub fn with_play(mut self, client: PlayClient) -> Self {
        self.play = Some(client);
        self
    }

    pub fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    /// What `owner` has.
    pub async fn snapshot(&self, owner: &str) -> Result<EntitlementSnapshot, PaymentsError> {
        Ok(self.store.snapshot(owner).await?)
    }

    /// Verifies a store purchase a device reports.
    ///
    /// Signed in (`owner` set), the purchase is claimed for that account and
    /// its whole snapshot comes back. Signed out, nothing is written: the
    /// snapshot holds just the verified product, for the device to keep, as
    /// App Review requires buying and Restore to work without an account.
    pub async fn verify_native(
        &self,
        owner: Option<&str>,
        proof: &PurchaseProof,
    ) -> Result<EntitlementSnapshot, PaymentsError> {
        let verified = self.verify_proof(proof).await?;
        let Some(owner) = owner else {
            return Ok(device_grant(&verified.purchase, now_unix()));
        };
        if let (Some(theirs), Some(ours)) = (
            verified.purchase.account_token.as_deref(),
            self.store.account_token(owner).await?,
        ) && !theirs.eq_ignore_ascii_case(&ours)
        {
            return Err(PaymentsError::NeedsOriginalAccount);
        }
        let record = active_record(verified.purchase, now_unix());
        match verified.detail {
            #[cfg(feature = "app-store")]
            Detail::AppStore(app_store) => {
                self.store
                    .record_app_store(owner, &app_store, record)
                    .await?
            }
            #[cfg(feature = "play")]
            Detail::PlaySubscription(subscription) => {
                self.store
                    .record_play_subscription(owner, &subscription, record)
                    .await?;
                self.acknowledge(&subscription).await;
            }
            Detail::None => self.store.record(owner, record).await?,
        }
        self.snapshot(owner).await
    }

    async fn verify_proof(&self, proof: &PurchaseProof) -> Result<Verified, PaymentsError> {
        match proof.provider {
            #[cfg(feature = "app-store")]
            Provider::AppStore => {
                let client = self
                    .app_store
                    .as_ref()
                    .ok_or(PaymentsError::NotConfigured(Provider::AppStore))?;
                let app_store = client.verify(&self.catalog, proof).await?;
                Ok(Verified {
                    purchase: app_store.clone().into_verified()?,
                    detail: Detail::AppStore(app_store),
                })
            }
            #[cfg(feature = "play")]
            Provider::PlayStore => {
                let client = self
                    .play
                    .as_ref()
                    .ok_or(PaymentsError::NotConfigured(Provider::PlayStore))?;
                let kind = self.catalog.get(&proof.product).map(|sold| sold.kind);
                if kind == Some(PurchaseKind::Subscription) {
                    let subscription = client.verify_subscription(&self.catalog, proof).await?;
                    return Ok(Verified {
                        purchase: subscription.clone().into_verified(),
                        detail: Detail::PlaySubscription(subscription),
                    });
                }
                Ok(Verified {
                    purchase: client.verify(&self.catalog, proof).await?,
                    detail: Detail::None,
                })
            }
            provider => Err(PaymentsError::NotConfigured(provider)),
        }
    }

    /// Looks a one-time store purchase up with its store, paid or not.
    /// Writes nothing: the caller decides whose it is.
    pub async fn one_time_purchase(
        &self,
        proof: &PurchaseProof,
    ) -> Result<StorePurchase, PaymentsError> {
        match proof.provider {
            #[cfg(feature = "app-store")]
            Provider::AppStore => {
                let client = self
                    .app_store
                    .as_ref()
                    .ok_or(PaymentsError::NotConfigured(Provider::AppStore))?;
                Ok(client.one_time(&self.catalog, proof).await?)
            }
            #[cfg(feature = "play")]
            Provider::PlayStore => {
                let client = self
                    .play
                    .as_ref()
                    .ok_or(PaymentsError::NotConfigured(Provider::PlayStore))?;
                Ok(client.one_time(&self.catalog, proof).await?)
            }
            provider => Err(PaymentsError::NotConfigured(provider)),
        }
    }

    /// A Stripe Checkout Session for `request`.
    #[cfg(feature = "stripe")]
    pub async fn checkout(
        &self,
        request: CheckoutRequest,
    ) -> Result<CheckoutSession, PaymentsError> {
        let client = self
            .stripe
            .as_ref()
            .ok_or(PaymentsError::NotConfigured(Provider::Stripe))?;
        Ok(client.create_checkout(&self.catalog, request).await?)
    }

    /// Handles one Stripe webhook delivery: the raw body and its
    /// `Stripe-Signature` header.
    #[cfg(feature = "stripe")]
    pub async fn handle_stripe_webhook(
        &self,
        payload: &[u8],
        signature: &str,
    ) -> Result<WebhookOutcome, WebhookFailure> {
        let client = self
            .stripe
            .as_ref()
            .ok_or_else(|| WebhookFailure::Retry("Stripe is not configured".into()))?;
        let event = Event::verified(payload, signature, client.config())
            .map_err(|_| WebhookFailure::Rejected)?;
        if self.store.event_seen(Provider::Stripe, &event.id).await? {
            return Ok(WebhookOutcome::Duplicate);
        }
        let outcome = self.apply_stripe(client, &event).await?;
        // Marked only once handled, so a failure is retried by Stripe.
        self.store.mark_event(Provider::Stripe, &event.id).await?;
        Ok(outcome)
    }

    #[cfg(feature = "stripe")]
    async fn apply_stripe(
        &self,
        client: &StripeClient,
        event: &Event,
    ) -> Result<WebhookOutcome, WebhookFailure> {
        match route_event(&self.catalog, &client.config().app, event) {
            StripeAction::Grant {
                user,
                product,
                purchase_id,
                created,
                ..
            } => {
                let record = PurchaseRecord {
                    provider: Provider::Stripe,
                    product,
                    id: purchase_id,
                    aliases: Vec::new(),
                    status: EntitlementStatus::Active,
                    expires_at_unix: None,
                    event_created: created,
                };
                stored(self.store.record(&user, record).await)
            }
            StripeAction::Revoke {
                purchase_id,
                created,
            } => {
                let owner = self
                    .store
                    .update(
                        Provider::Stripe,
                        &purchase_id,
                        EntitlementStatus::Revoked,
                        None,
                        created,
                    )
                    .await?;
                Ok(owner.map_or(WebhookOutcome::Unlinked, |_| WebhookOutcome::Handled))
            }
            StripeAction::RefreshSubscription {
                subscription_id,
                user,
                deleted,
                created,
            } => {
                let subscription = match deleted {
                    Some(subscription) => subscription,
                    None => client
                        .subscription(&subscription_id)
                        .await
                        .map_err(|error| WebhookFailure::Retry(error.to_string()))?,
                };
                let Some(product) = subscription.product(&self.catalog).cloned() else {
                    return Ok(WebhookOutcome::Ignored("other_product"));
                };
                let change = SubscriptionChange {
                    product,
                    subscription,
                    user,
                    event_id: event.id.clone(),
                    event_kind: event.kind.clone(),
                    event_created: created,
                };
                match self.store.record_stripe_subscription(change).await {
                    Ok(Some(_)) => Ok(WebhookOutcome::Handled),
                    Ok(None) => Ok(WebhookOutcome::Unlinked),
                    Err(StoreError::ClaimedByAnother) => Ok(WebhookOutcome::Conflict),
                    Err(error) => Err(error.into()),
                }
            }
            StripeAction::Ignore(reason) => Ok(WebhookOutcome::Ignored(reason)),
        }
    }

    /// Handles one App Store Server Notification V2: its `signedPayload`.
    #[cfg(feature = "app-store")]
    pub async fn handle_app_store_notification(
        &self,
        signed_payload: &str,
    ) -> Result<WebhookOutcome, WebhookFailure> {
        let client = self
            .app_store
            .as_ref()
            .ok_or_else(|| WebhookFailure::Retry("the App Store is not configured".into()))?;
        let reference = match client.route_notification(&self.catalog, signed_payload) {
            Ok(NotificationAction::Refresh(reference)) => reference,
            Ok(NotificationAction::Ignore(reason)) => return Ok(WebhookOutcome::Ignored(reason)),
            Err(_) => return Err(WebhookFailure::Rejected),
        };
        let Some(owner) = self
            .store
            .owner_of(Provider::AppStore, &reference.original_transaction_id)
            .await?
        else {
            return Ok(WebhookOutcome::Unlinked);
        };
        let purchase = client
            .current(&self.catalog, &reference)
            .await
            .map_err(|error| WebhookFailure::Retry(error.to_string()))?;
        let record = PurchaseRecord {
            provider: Provider::AppStore,
            product: purchase.product.clone(),
            id: purchase.original_transaction_id.clone(),
            aliases: if purchase.transaction_id == purchase.original_transaction_id {
                Vec::new()
            } else {
                vec![purchase.transaction_id.clone()]
            },
            status: if purchase.revoked_at_unix.is_some() {
                EntitlementStatus::Revoked
            } else {
                EntitlementStatus::Active
            },
            expires_at_unix: purchase.expires_at_unix,
            event_created: now_unix(),
        };
        stored(self.store.record_app_store(&owner, &purchase, record).await)
    }
}

#[cfg(feature = "play")]
impl<S: Store> PaymentsService<S> {
    /// Handles one Google Play real-time developer notification: the secret
    /// in the address Pub/Sub was given, and the body it pushed.
    pub async fn handle_play_notification(
        &self,
        secret: &str,
        body: &[u8],
    ) -> Result<WebhookOutcome, WebhookFailure> {
        let client = self
            .play
            .as_ref()
            .ok_or_else(|| WebhookFailure::Retry("Google Play is not configured".into()))?;
        match client.voided_one_time(secret, body) {
            Ok(Some(token)) => return self.refresh_play_one_time(client, &token).await,
            Ok(None) => {}
            Err(_) => return Err(WebhookFailure::Rejected),
        }
        let token = match client.route_notification(secret, body) {
            Ok(play::NotificationAction::Refresh { purchase_token }) => purchase_token,
            Ok(play::NotificationAction::Ignore(reason)) => {
                return Ok(WebhookOutcome::Ignored(reason));
            }
            Err(_) => return Err(WebhookFailure::Rejected),
        };
        let subscription = match client.subscription(&self.catalog, &token).await {
            Ok(subscription) => subscription,
            // Not paid yet, another product's, or so old that Google forgot
            // it. Sending it again would change nothing.
            Err(VerifyError::Rejected | VerifyError::NotFound) => {
                return Ok(WebhookOutcome::Ignored("not_a_paid_subscription"));
            }
            Err(error) => return Err(WebhookFailure::Retry(error.to_string())),
        };
        // Somebody who signs up again in Google Play itself brings a new
        // token, which only names the one their account is known by.
        let mut owner = self.store.owner_of(Provider::PlayStore, &token).await?;
        if owner.is_none()
            && let Some(linked) = &subscription.linked_purchase_token
        {
            owner = self.store.owner_of(Provider::PlayStore, linked).await?;
        }
        let Some(owner) = owner else {
            return Ok(WebhookOutcome::Unlinked);
        };
        let record = active_record(subscription.clone().into_verified(), now_unix());
        let outcome = stored(
            self.store
                .record_play_subscription(&owner, &subscription, record)
                .await,
        )?;
        if outcome == WebhookOutcome::Handled {
            self.acknowledge(&subscription).await;
        }
        Ok(outcome)
    }

    /// Asks Google about a one-time purchase it called voided, and revokes it
    /// if Google no longer counts it as bought. A refund that lets the buyer
    /// keep the product leaves it bought, and changes nothing here.
    async fn refresh_play_one_time(
        &self,
        client: &PlayClient,
        token: &str,
    ) -> Result<WebhookOutcome, WebhookFailure> {
        let owner = self.store.owner_of(Provider::PlayStore, token).await?;
        if owner.is_none() {
            return Ok(WebhookOutcome::Unlinked);
        }
        // The notification names no product, and Google is asked by product.
        let sold =
            self.catalog.products().iter().filter(|product| {
                product.kind == PurchaseKind::OneTime && product.play_id.is_some()
            });
        let mut asked = false;
        for product in sold {
            asked = true;
            let proof = PurchaseProof {
                provider: Provider::PlayStore,
                product: product.key.clone(),
                token: token.to_string(),
                transaction_id: token.to_string(),
            };
            match client.one_time(&self.catalog, &proof).await {
                Ok(found) if found.standing == Standing::Refunded => break,
                Ok(_) => return Ok(WebhookOutcome::Ignored("still_bought")),
                Err(VerifyError::NotFound) => {}
                Err(error) => return Err(WebhookFailure::Retry(error.to_string())),
            }
        }
        if !asked {
            return Ok(WebhookOutcome::Ignored("other_product"));
        }
        // Cancelled, or gone from every product Google was asked about.
        self.store
            .update(
                Provider::PlayStore,
                token,
                EntitlementStatus::Revoked,
                None,
                now_unix(),
            )
            .await?;
        Ok(WebhookOutcome::Handled)
    }

    /// Brings `owner`'s Google Play subscription up to date, for a
    /// notification that never came.
    pub async fn refresh_play_subscription(
        &self,
        owner: &str,
        purchase_token: &str,
    ) -> Result<(), PaymentsError> {
        let client = self
            .play
            .as_ref()
            .ok_or(PaymentsError::NotConfigured(Provider::PlayStore))?;
        let subscription = client.subscription(&self.catalog, purchase_token).await?;
        let record = active_record(subscription.clone().into_verified(), now_unix());
        self.store
            .record_play_subscription(owner, &subscription, record)
            .await?;
        self.acknowledge(&subscription).await;
        Ok(())
    }

    /// Tells Google that a stored subscription was delivered. A failure is
    /// left for the next notification or refresh, and the app acknowledges it
    /// as well: Google allows three days.
    async fn acknowledge(&self, subscription: &PlaySubscription) {
        if subscription.needs_acknowledging
            && let Some(client) = &self.play
        {
            let _ = client.acknowledge(&self.catalog, subscription).await;
        }
    }
}

/// A verified purchase, and the provider's whole answer, for a store that
/// keeps more than the purchase record.
struct Verified {
    purchase: VerifiedPurchase,
    detail: Detail,
}

#[cfg_attr(
    not(feature = "play"),
    allow(dead_code, reason = "Every other provider brings its own detail.")
)]
enum Detail {
    #[cfg(feature = "app-store")]
    AppStore(AppStorePurchase),
    #[cfg(feature = "play")]
    PlaySubscription(PlaySubscription),
    /// A one-time purchase: the record says everything.
    None,
}

/// A write's result as an outcome: a claim conflict will not resolve on a
/// retry, so it is reported rather than failed.
#[cfg_attr(
    not(any(feature = "stripe", feature = "app-store", feature = "play")),
    allow(dead_code, reason = "Used by the webhook handlers.")
)]
fn stored(result: Result<(), StoreError>) -> Result<WebhookOutcome, WebhookFailure> {
    match result {
        Ok(()) => Ok(WebhookOutcome::Handled),
        Err(StoreError::ClaimedByAnother) => Ok(WebhookOutcome::Conflict),
        Err(error) => Err(error.into()),
    }
}

fn active_record(purchase: VerifiedPurchase, now: i64) -> PurchaseRecord {
    PurchaseRecord {
        provider: purchase.provider,
        product: purchase.product,
        id: purchase.id,
        aliases: purchase.aliases,
        status: EntitlementStatus::Active,
        expires_at_unix: purchase.expires_at_unix,
        event_created: now,
    }
}

/// The device's record of one verified purchase: the product and its
/// store, never the receipt or a purchase id.
fn device_grant(purchase: &VerifiedPurchase, verified_at: i64) -> EntitlementSnapshot {
    let mut snapshot = EntitlementSnapshot {
        revision: 1,
        ..Default::default()
    };
    snapshot.items.insert(
        purchase.product.clone(),
        Entitlement {
            product: purchase.product.clone(),
            provider: purchase.provider,
            status: EntitlementStatus::Active,
            provider_purchase_id: String::new(),
            granted_at_unix: verified_at,
            expires_at_unix: purchase.expires_at_unix,
        },
    );
    snapshot
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        catalog::{CatalogProduct, PurchaseKind},
        entitlements::ProductKey,
        server::store::MemoryStore,
    };

    fn catalog() -> Catalog {
        Catalog::new(vec![
            CatalogProduct::new("full_game", PurchaseKind::OneTime)
                .stripe_price("price_full")
                .store_id("com.example.app.full_game"),
            CatalogProduct::new("membership", PurchaseKind::Subscription)
                .stripe_price("price_annual")
                .former_stripe_price("price_annual_2025")
                .store_id("com.example.app.annual"),
        ])
        .unwrap()
    }

    #[cfg(feature = "play")]
    mod google_play {
        use super::*;
        use crate::server::play::testing::{Google, push};

        const READ: &str = "GET /androidpublisher/v3/applications/com.example.game/purchases/subscriptionsv2/tokens/";

        fn proof(token: &str) -> PurchaseProof {
            PurchaseProof {
                provider: Provider::PlayStore,
                product: ProductKey::from("membership"),
                token: token.into(),
                transaction_id: token.into(),
            }
        }

        fn says(
            google: &Google,
            state: &str,
            expiry: &str,
            linked: Option<&str>,
            acknowledged: bool,
        ) {
            *google.says.lock().unwrap() = (
                200,
                serde_json::json!({
                    "subscriptionState": state,
                    "acknowledgementState": if acknowledged { "ACKNOWLEDGEMENT_STATE_ACKNOWLEDGED" } else { "ACKNOWLEDGEMENT_STATE_PENDING" },
                    "linkedPurchaseToken": linked,
                    "lineItems": [{ "productId": "com.example.app.annual", "expiryTime": expiry, "autoRenewingPlan": { "autoRenewEnabled": true } }]
                }),
            );
        }

        fn about(token: &str) -> Vec<u8> {
            push(serde_json::json!({
                "packageName": "com.example.game",
                "subscriptionNotification": { "notificationType": 2, "purchaseToken": token }
            }))
        }

        async fn until(service: &PaymentsService<MemoryStore>, owner: &str) -> Option<i64> {
            let snapshot = service.snapshot(owner).await.unwrap();
            snapshot
                .items
                .get(&ProductKey::from("membership"))?
                .expires_at_unix
        }

        const ACTIVE: &str = "SUBSCRIPTION_STATE_ACTIVE";

        #[tokio::test]
        async fn a_membership_is_bought_acknowledged_renewed_and_ended() {
            let google = Google::start().await;
            let service =
                PaymentsService::new(catalog(), MemoryStore::new()).with_play(google.client());

            says(&google, ACTIVE, "2100-01-01T00:00:00Z", None, false);
            let bought = service
                .verify_native(Some("ann"), &proof("one"))
                .await
                .unwrap();
            assert!(bought.owns_at("membership", now_unix()));
            assert_eq!(google.asked(), [
                format!("{READ}one"),
                "POST /androidpublisher/v3/applications/com.example.game/purchases/subscriptions/com.example.app.annual/tokens/one:acknowledge".into(),
            ]);

            // Renewed. Nothing is left to acknowledge.
            says(&google, ACTIVE, "2101-01-01T00:00:00Z", None, true);
            assert_eq!(
                service
                    .handle_play_notification("our-secret", &about("one"))
                    .await,
                Ok(WebhookOutcome::Handled)
            );
            assert_eq!(until(&service, "ann").await, Some(4_133_980_800));
            assert_eq!(google.asked(), [format!("{READ}one")]);

            // Signed up again in Google Play itself, without the app.
            says(&google, ACTIVE, "2102-01-01T00:00:00Z", Some("one"), false);
            assert_eq!(
                service
                    .handle_play_notification("our-secret", &about("two"))
                    .await,
                Ok(WebhookOutcome::Handled)
            );
            assert_eq!(
                service.store().owner_of(Provider::PlayStore, "two").await,
                Ok(Some("ann".into()))
            );
            assert_eq!(google.asked().len(), 2, "read and acknowledged");

            // Refunded: Google ends it at once.
            says(
                &google,
                "SUBSCRIPTION_STATE_EXPIRED",
                "2026-01-01T00:00:00Z",
                Some("one"),
                true,
            );
            service
                .refresh_play_subscription("ann", "two")
                .await
                .unwrap();
            let (_, record) = service.store().get(Provider::PlayStore, "two").unwrap();
            assert!(record.expires_at_unix.unwrap() <= now_unix());
        }

        #[tokio::test]
        async fn a_membership_stays_with_the_account_that_claimed_it() {
            let google = Google::start().await;
            let service =
                PaymentsService::new(catalog(), MemoryStore::new()).with_play(google.client());
            says(&google, ACTIVE, "2100-01-01T00:00:00Z", None, true);
            service
                .verify_native(Some("ann"), &proof("one"))
                .await
                .unwrap();
            assert_eq!(
                service.verify_native(Some("ben"), &proof("one")).await,
                Err(PaymentsError::NeedsOriginalAccount)
            );
            // Nor through the subscription that replaced it.
            says(&google, ACTIVE, "2100-01-01T00:00:00Z", Some("one"), true);
            assert_eq!(
                service.verify_native(Some("ben"), &proof("two")).await,
                Err(PaymentsError::NeedsOriginalAccount)
            );
            assert_eq!(until(&service, "ben").await, None);
        }

        #[tokio::test]
        async fn notifications_are_refused_ignored_or_sent_again_as_they_should_be() {
            let google = Google::start().await;
            let service =
                PaymentsService::new(catalog(), MemoryStore::new()).with_play(google.client());
            assert_eq!(
                service
                    .handle_play_notification("guess", &about("one"))
                    .await,
                Err(WebhookFailure::Rejected)
            );
            assert!(
                google.asked().is_empty(),
                "a forged one costs Google nothing"
            );

            says(&google, ACTIVE, "2100-01-01T00:00:00Z", None, false);
            assert_eq!(
                service
                    .handle_play_notification("our-secret", &about("one"))
                    .await,
                Ok(WebhookOutcome::Unlinked)
            );
            assert_eq!(
                google.asked(),
                [format!("{READ}one")],
                "nobody has it yet, so it is not acknowledged"
            );

            says(
                &google,
                "SUBSCRIPTION_STATE_PENDING",
                "2100-01-01T00:00:00Z",
                None,
                false,
            );
            assert_eq!(
                service
                    .handle_play_notification("our-secret", &about("one"))
                    .await,
                Ok(WebhookOutcome::Ignored("not_a_paid_subscription"))
            );
            google.says.lock().unwrap().0 = 410;
            assert_eq!(
                service
                    .handle_play_notification("our-secret", &about("one"))
                    .await,
                Ok(WebhookOutcome::Ignored("not_a_paid_subscription"))
            );
            google.says.lock().unwrap().0 = 503;
            assert!(matches!(
                service
                    .handle_play_notification("our-secret", &about("one"))
                    .await,
                Err(WebhookFailure::Retry(_))
            ));
        }
    }

    fn record(id: &str, created: i64) -> PurchaseRecord {
        PurchaseRecord {
            provider: Provider::Stripe,
            product: ProductKey::from("full_game"),
            id: id.into(),
            aliases: vec![format!("{id}_alias")],
            status: EntitlementStatus::Active,
            expires_at_unix: None,
            event_created: created,
        }
    }

    #[tokio::test]
    async fn a_purchase_and_its_aliases_belong_to_the_first_account_that_claims_them() {
        let store = MemoryStore::new();
        store.record("alice", record("pi_1", 10)).await.unwrap();
        assert_eq!(
            store.record("bob", record("pi_1", 11)).await,
            Err(StoreError::ClaimedByAnother)
        );
        let mut by_alias = record("pi_2", 11);
        by_alias.aliases = vec!["pi_1_alias".into()];
        assert_eq!(
            store.record("bob", by_alias).await,
            Err(StoreError::ClaimedByAnother)
        );
        assert_eq!(
            store
                .owner_of(Provider::Stripe, "pi_1_alias")
                .await
                .unwrap()
                .as_deref(),
            Some("alice")
        );
        // The same account may record it again.
        store.record("alice", record("pi_1", 12)).await.unwrap();
    }

    #[tokio::test]
    async fn an_older_event_never_overwrites_a_newer_one() {
        let store = MemoryStore::new();
        store.record("alice", record("pi_1", 10)).await.unwrap();
        store
            .update(
                Provider::Stripe,
                "pi_1",
                EntitlementStatus::Revoked,
                None,
                20,
            )
            .await
            .unwrap();
        // A late copy of the original grant arrives.
        store.record("alice", record("pi_1", 10)).await.unwrap();
        assert!(!store.snapshot("alice").await.unwrap().owns("full_game"));
        // So does a late revocation, after a newer grant.
        store.record("alice", record("pi_1", 30)).await.unwrap();
        store
            .update(
                Provider::Stripe,
                "pi_1",
                EntitlementStatus::Revoked,
                None,
                25,
            )
            .await
            .unwrap();
        assert!(store.snapshot("alice").await.unwrap().owns("full_game"));
        assert_eq!(
            store
                .update(
                    Provider::Stripe,
                    "pi_unknown",
                    EntitlementStatus::Revoked,
                    None,
                    40
                )
                .await,
            Ok(None)
        );
    }

    #[tokio::test]
    async fn an_active_grant_outranks_a_revoked_one_of_the_same_product() {
        let store = MemoryStore::new();
        store.record("alice", record("pi_1", 10)).await.unwrap();
        store
            .update(
                Provider::Stripe,
                "pi_1",
                EntitlementStatus::Revoked,
                None,
                20,
            )
            .await
            .unwrap();
        let mut from_the_store = record("2000000000000", 30);
        from_the_store.provider = Provider::AppStore;
        store.record("alice", from_the_store).await.unwrap();
        let snapshot = store.snapshot("alice").await.unwrap();
        assert!(snapshot.owns("full_game"));
        assert_eq!(
            snapshot.items[&ProductKey::from("full_game")].provider,
            Provider::AppStore
        );
        assert!(store.snapshot("bob").await.unwrap().items.is_empty());
    }

    #[tokio::test]
    async fn a_provider_without_a_client_is_not_configured() {
        let service = PaymentsService::new(catalog(), MemoryStore::new());
        let proof = PurchaseProof {
            provider: Provider::Stripe,
            product: ProductKey::from("full_game"),
            token: "x".into(),
            transaction_id: "x".into(),
        };
        assert_eq!(
            service.verify_native(Some("alice"), &proof).await,
            Err(PaymentsError::NotConfigured(Provider::Stripe))
        );
    }

    #[test]
    fn a_device_grant_names_only_the_verified_product_and_no_receipt() {
        let purchase = VerifiedPurchase {
            provider: Provider::PlayStore,
            product: ProductKey::from("theme.space"),
            id: "synthetic-private-token".into(),
            aliases: vec!["GPA.1".into()],
            account_token: None,
            expires_at_unix: None,
        };
        let grant = device_grant(&purchase, 42);
        assert!(grant.owns("theme.space"));
        assert_eq!(grant.active_products().count(), 1);
        let item = &grant.items[&ProductKey::from("theme.space")];
        assert_eq!(item.provider, Provider::PlayStore);
        assert_eq!(item.granted_at_unix, 42);
        assert!(
            !serde_json::to_string(&grant)
                .unwrap()
                .contains("synthetic-private-token")
        );
    }

    #[test]
    fn a_claim_conflict_is_an_outcome_and_a_database_failure_is_a_retry() {
        assert_eq!(stored(Ok(())), Ok(WebhookOutcome::Handled));
        assert_eq!(
            stored(Err(StoreError::ClaimedByAnother)),
            Ok(WebhookOutcome::Conflict)
        );
        assert!(matches!(
            stored(Err(StoreError::Unavailable("down".into()))),
            Err(WebhookFailure::Retry(_))
        ));
        assert_eq!(
            PaymentsError::from(StoreError::ClaimedByAnother),
            PaymentsError::NeedsOriginalAccount
        );
    }

    #[cfg(feature = "stripe")]
    mod stripe {
        use super::*;
        use crate::server::stripe::StripeConfig;
        use serde_json::{Value, json};

        const SECRET: &str = "whsec_test";

        fn service() -> PaymentsService<MemoryStore> {
            PaymentsService::new(catalog(), MemoryStore::new()).with_stripe(StripeClient::new(
                StripeConfig {
                    secret_key: "sk_test".into(),
                    webhook_secret: SECRET.into(),
                    app: "swift-circuits".into(),
                },
            ))
        }

        fn delivery(id: &str, kind: &str, created: i64, object: Value) -> (Vec<u8>, String) {
            let payload = serde_json::to_vec(&json!({
                "id": id, "type": kind, "created": created, "data": { "object": object },
            }))
            .unwrap();
            let timestamp = now_unix();
            let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, SECRET.as_bytes());
            let mut signed = format!("{timestamp}.").into_bytes();
            signed.extend_from_slice(&payload);
            let tag = ring::hmac::sign(&key, &signed);
            let hex: String = tag
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            (payload, format!("t={timestamp},v1={hex}"))
        }

        fn paid(user: &str) -> Value {
            json!({
                "id": "cs_1", "mode": "payment", "payment_status": "paid", "payment_intent": "pi_1",
                "metadata": { "user_id": user, "product_key": "full_game", "g3_app": "swift-circuits" },
            })
        }

        async fn deliver(
            service: &PaymentsService<MemoryStore>,
            (payload, header): (Vec<u8>, String),
        ) -> Result<WebhookOutcome, WebhookFailure> {
            service.handle_stripe_webhook(&payload, &header).await
        }

        #[tokio::test]
        async fn a_paid_checkout_grants_and_a_full_refund_revokes() {
            let service = service();
            let granted = deliver(
                &service,
                delivery("evt_1", "checkout.session.completed", 10, paid("alice")),
            )
            .await;
            assert_eq!(granted, Ok(WebhookOutcome::Handled));
            assert!(service.snapshot("alice").await.unwrap().owns("full_game"));

            let refund = json!({ "refunded": true, "payment_intent": "pi_1" });
            let revoked = deliver(&service, delivery("evt_2", "charge.refunded", 20, refund)).await;
            assert_eq!(revoked, Ok(WebhookOutcome::Handled));
            assert!(!service.snapshot("alice").await.unwrap().owns("full_game"));
        }

        #[tokio::test]
        async fn a_repeated_event_is_handled_once_and_a_forged_one_is_refused() {
            let service = service();
            let first = delivery("evt_1", "checkout.session.completed", 10, paid("alice"));
            assert_eq!(
                deliver(&service, first.clone()).await,
                Ok(WebhookOutcome::Handled)
            );
            assert_eq!(
                deliver(&service, first.clone()).await,
                Ok(WebhookOutcome::Duplicate)
            );
            let (payload, _) = first;
            assert_eq!(
                service.handle_stripe_webhook(&payload, "t=1,v1=00").await,
                Err(WebhookFailure::Rejected)
            );
        }

        #[tokio::test]
        async fn a_refund_that_arrives_first_is_not_undone_by_its_late_grant() {
            let service = service();
            let refund = json!({ "refunded": true, "payment_intent": "pi_1" });
            // Nobody holds the purchase yet; the store keeps the refund for it.
            assert_eq!(
                deliver(&service, delivery("evt_2", "charge.refunded", 20, refund)).await,
                Ok(WebhookOutcome::Unlinked)
            );
            deliver(
                &service,
                delivery("evt_1", "checkout.session.completed", 10, paid("alice")),
            )
            .await
            .unwrap();
            assert!(!service.snapshot("alice").await.unwrap().owns("full_game"));
        }

        #[tokio::test]
        async fn a_payment_another_account_holds_is_a_conflict_not_a_retry() {
            let service = service();
            deliver(
                &service,
                delivery("evt_1", "checkout.session.completed", 10, paid("alice")),
            )
            .await
            .unwrap();
            assert_eq!(
                deliver(
                    &service,
                    delivery("evt_2", "checkout.session.completed", 11, paid("bob"))
                )
                .await,
                Ok(WebhookOutcome::Conflict)
            );
            assert!(!service.snapshot("bob").await.unwrap().owns("full_game"));
        }

        #[tokio::test]
        async fn a_deleted_subscription_ends_access_for_its_customer() {
            let service = service();
            service.store().set_customer("cus_1", "carol");
            let subscription = json!({
                "id": "sub_1", "customer": "cus_1", "status": "active",
                "items": { "data": [ { "price": "price_annual", "current_period_end": 5_000 } ] },
            });
            let outcome = deliver(
                &service,
                delivery(
                    "evt_1",
                    "customer.subscription.deleted",
                    1_000,
                    subscription,
                ),
            )
            .await;
            assert_eq!(outcome, Ok(WebhookOutcome::Handled));
            let (owner, record) = service.store().get(Provider::Stripe, "sub_1").unwrap();
            assert_eq!(owner, "carol");
            assert_eq!(record.expires_at_unix, Some(1_000));
            assert!(
                !service
                    .snapshot("carol")
                    .await
                    .unwrap()
                    .owns_at("membership", 1_000)
            );
            assert!(
                service
                    .snapshot("carol")
                    .await
                    .unwrap()
                    .owns_at("membership", 999)
            );
        }

        #[tokio::test]
        async fn a_subscription_at_a_former_price_is_still_this_product() {
            let service = service();
            service.store().set_customer("cus_1", "carol");
            let outcome = async |id: &str, price: &str| {
                let subscription = json!({
                    "id": id, "customer": "cus_1", "status": "active",
                    "items": { "data": [ { "price": price, "current_period_end": 5_000 } ] },
                });
                deliver(
                    &service,
                    delivery(id, "customer.subscription.deleted", 1_000, subscription),
                )
                .await
            };
            assert_eq!(
                outcome("sub_1", "price_annual_2025").await,
                Ok(WebhookOutcome::Handled)
            );
            let (_, record) = service.store().get(Provider::Stripe, "sub_1").unwrap();
            assert_eq!(record.product, ProductKey::from("membership"));
            assert_eq!(
                outcome("sub_2", "price_of_another_app").await,
                Ok(WebhookOutcome::Ignored("other_product"))
            );
        }

        /// Keeps every subscription change it is handed, as an app that
        /// stores a subscription its own way does.
        #[derive(Default)]
        struct KeepsChanges {
            inner: MemoryStore,
            changes: std::sync::Mutex<Vec<SubscriptionChange>>,
        }

        impl Store for KeepsChanges {
            async fn record(&self, owner: &str, record: PurchaseRecord) -> Result<(), StoreError> {
                self.inner.record(owner, record).await
            }

            async fn update(
                &self,
                provider: Provider,
                id: &str,
                status: EntitlementStatus,
                expires_at_unix: Option<i64>,
                event_created: i64,
            ) -> Result<Option<String>, StoreError> {
                self.inner
                    .update(provider, id, status, expires_at_unix, event_created)
                    .await
            }

            async fn owner_of(
                &self,
                provider: Provider,
                id: &str,
            ) -> Result<Option<String>, StoreError> {
                self.inner.owner_of(provider, id).await
            }

            async fn snapshot(&self, owner: &str) -> Result<EntitlementSnapshot, StoreError> {
                self.inner.snapshot(owner).await
            }

            async fn event_seen(
                &self,
                provider: Provider,
                event_id: &str,
            ) -> Result<bool, StoreError> {
                self.inner.event_seen(provider, event_id).await
            }

            async fn mark_event(
                &self,
                provider: Provider,
                event_id: &str,
            ) -> Result<(), StoreError> {
                self.inner.mark_event(provider, event_id).await
            }

            async fn record_stripe_subscription(
                &self,
                change: SubscriptionChange,
            ) -> Result<Option<String>, StoreError> {
                self.changes.lock().unwrap().push(change);
                Ok(Some("dave".into()))
            }
        }

        #[tokio::test]
        async fn a_store_that_keeps_subscriptions_its_own_way_gets_the_whole_change() {
            let service = PaymentsService::new(catalog(), KeepsChanges::default()).with_stripe(
                StripeClient::new(StripeConfig {
                    secret_key: "sk_test".into(),
                    webhook_secret: SECRET.into(),
                    app: "swift-circuits".into(),
                }),
            );
            let subscription = json!({
                "id": "sub_1", "customer": "cus_1", "status": "past_due", "cancel_at": 5_000,
                "metadata": { "user_id": "user:dave" },
                "items": { "data": [ { "price": "price_annual", "current_period_end": 5_000 } ] },
            });
            let (payload, header) = delivery(
                "evt_9",
                "customer.subscription.deleted",
                1_000,
                subscription,
            );
            assert_eq!(
                service.handle_stripe_webhook(&payload, &header).await,
                Ok(WebhookOutcome::Handled)
            );
            let changes = service.store().changes.lock().unwrap();
            let [change] = changes.as_slice() else {
                panic!("one change");
            };
            assert_eq!(change.user.as_deref(), Some("user:dave"));
            assert_eq!(
                (change.event_id.as_str(), change.event_kind.as_str()),
                ("evt_9", "customer.subscription.deleted")
            );
            assert_eq!(change.event_created, 1_000);
            assert_eq!(change.product, ProductKey::from("membership"));
            assert_eq!(
                change.subscription.status,
                crate::server::stripe::SubscriptionStatus::Canceled
            );
            assert!(change.subscription.cancel_at_period_end);
            assert_eq!(change.record().expires_at_unix, Some(1_000));
        }

        #[tokio::test]
        async fn another_apps_event_is_ignored() {
            let service = service();
            let mut other = paid("alice");
            other["metadata"]["g3_app"] = json!("tally");
            assert_eq!(
                deliver(
                    &service,
                    delivery("evt_1", "checkout.session.completed", 10, other)
                )
                .await,
                Ok(WebhookOutcome::Ignored("other_app"))
            );
            assert!(service.snapshot("alice").await.unwrap().items.is_empty());
        }
    }

    #[cfg(feature = "app-store")]
    mod app_store {
        use super::*;
        use crate::{
            apple_jws::testing,
            server::app_store::{AppStoreClient, AppStoreConfig},
        };
        use serde_json::json;

        fn service() -> PaymentsService<MemoryStore> {
            PaymentsService::new(catalog(), MemoryStore::new()).with_app_store(
                AppStoreClient::with_verifier(
                    AppStoreConfig {
                        issuer_id: "issuer".into(),
                        key_id: "key".into(),
                        private_key_pem: String::new(),
                        bundle_id: "com.example.app".into(),
                        app_apple_id: None,
                    },
                    testing::verifier(),
                ),
            )
        }

        #[tokio::test]
        async fn notifications_are_refused_ignored_or_left_for_their_purchase_to_link() {
            let service = service();
            assert_eq!(
                service.handle_app_store_notification("e30.e30.e30").await,
                Err(WebhookFailure::Rejected)
            );
            let test = testing::sign(&json!({ "notificationType": "TEST" }));
            assert_eq!(
                service.handle_app_store_notification(&test).await,
                Ok(WebhookOutcome::Ignored("test"))
            );
        }

        #[tokio::test]
        async fn a_notification_for_a_purchase_nobody_claimed_is_unlinked() {
            // `route_notification` checks certificates against the real clock,
            // which is inside the synthetic chain's validity until 2126.
            let transaction = testing::sign(&json!({
                "transactionId": "2000000000000", "originalTransactionId": "2000000000000",
                "bundleId": "com.example.app", "productId": "com.example.app.annual",
                "expiresDate": 1_900_000_000_000_i64,
            }));
            let notification = testing::sign(&json!({
                "notificationType": "DID_RENEW",
                "data": { "bundleId": "com.example.app", "environment": "Sandbox", "signedTransactionInfo": transaction },
            }));
            assert_eq!(
                service().handle_app_store_notification(&notification).await,
                Ok(WebhookOutcome::Unlinked)
            );
        }
    }
}
