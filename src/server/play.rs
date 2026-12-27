//! Google Play: verifying a purchase token through the Android Publisher API,
//! keeping subscriptions current, and real-time developer notifications.
//!
//! The server signs in to Google as a service account (an RS256 assertion
//! exchanged for an access token), then reads the purchase the token names.
//! Only a purchased, not cancelled or pending, one-time purchase of a product
//! in the app's catalog verifies. A subscription's state always comes from
//! the API: the device knows no expiry, and a notification only says which
//! purchase to read again, so one that arrives late or twice cannot roll a
//! renewal or a refund back.

use serde::{Deserialize, Serialize};

use super::{
    Standing, StorePurchase, VerifiedPurchase, VerifyError, env_value, http_client, jwt, now_unix,
};
use crate::{
    catalog::{Catalog, CatalogProduct, PurchaseKind},
    entitlements::{ProductKey, Provider, PurchaseProof},
};

const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const PUBLISHER_SCOPE: &str = "https://www.googleapis.com/auth/androidpublisher";
const PUBLISHER_ORIGIN: &str = "https://androidpublisher.googleapis.com";
const APPLICATIONS_PATH: &str = "/androidpublisher/v3/applications/";

/// Longest purchase token accepted. Google's are a few hundred characters.
const MAX_TOKEN_LEN: usize = 8192;

/// A Google Cloud service account with access to the app in Play Console.
#[derive(Clone)]
pub struct PlayConfig {
    pub service_account_email: String,
    /// The service account's PKCS#8 PEM private key.
    pub private_key_pem: String,
    /// The app's package name, such as `net.g3tech.swiftcircuits`.
    pub package_name: String,
    /// What the address given to Cloud Pub/Sub ends in
    /// (`.../play_notifications?token=<secret>`). Google signs nothing that is
    /// checked here, so without a secret no notification is taken.
    pub notification_secret: Option<String>,
}

impl std::fmt::Debug for PlayConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlayConfig")
            .field("service_account_email", &self.service_account_email)
            .field("private_key_pem", &"[redacted]")
            .field("package_name", &self.package_name)
            .field(
                "notification_secret",
                &self.notification_secret.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

impl PlayConfig {
    /// From `GOOGLE_PLAY_SERVICE_ACCOUNT_EMAIL`, `GOOGLE_PLAY_PRIVATE_KEY` and
    /// `ANDROID_PACKAGE_NAME`, the names Swift Circuits already deploys with,
    /// and the optional `GOOGLE_PLAY_NOTIFICATION_SECRET`.
    pub fn from_env() -> Result<Self, VerifyError> {
        Ok(Self {
            service_account_email: env_value("GOOGLE_PLAY_SERVICE_ACCOUNT_EMAIL")?,
            private_key_pem: env_value("GOOGLE_PLAY_PRIVATE_KEY")?,
            package_name: env_value("ANDROID_PACKAGE_NAME")?,
            notification_secret: env_value("GOOGLE_PLAY_NOTIFICATION_SECRET").ok(),
        })
    }
}

impl PlayConfig {
    /// Whether the private key can sign, to find out at start rather than at
    /// the first purchase.
    #[cfg(feature = "standalone")]
    pub(crate) fn has_usable_key(&self) -> bool {
        jwt::rs256(&serde_json::json!({}), &self.private_key_pem).is_ok()
    }
}

/// Verifies Play purchases for one app.
#[derive(Clone, Debug)]
pub struct PlayClient {
    config: PlayConfig,
    /// Google's, except in this crate's own tests.
    publisher_origin: String,
    token_url: String,
}

impl PlayClient {
    pub fn new(config: PlayConfig) -> Self {
        Self {
            config,
            publisher_origin: PUBLISHER_ORIGIN.into(),
            token_url: TOKEN_URL.into(),
        }
    }

    /// Against a server that plays Google.
    #[cfg(test)]
    pub(crate) fn against(config: PlayConfig, origin: &str) -> Self {
        Self {
            config,
            publisher_origin: origin.into(),
            token_url: format!("{origin}/token"),
        }
    }

    /// The purchase `proof` names, once Google confirms it is a current
    /// purchase of that product. Writes nothing.
    ///
    /// A subscription that has lapsed still verifies: its expiry says that it
    /// is not owned, and linking it lets a later recovery reach the same
    /// account.
    pub async fn verify(
        &self,
        catalog: &Catalog,
        proof: &PurchaseProof,
    ) -> Result<VerifiedPurchase, VerifyError> {
        checked_proof(proof)?;
        let (product, product_id) = sold(catalog, &proof.product)?;
        if product.kind == PurchaseKind::Subscription {
            let subscription = self.verify_subscription(catalog, proof).await?;
            return Ok(subscription.into_verified());
        }
        let purchase: ProductPurchase = self
            .get(&["purchases", "products", product_id, "tokens", &proof.token])
            .await?;
        verified_purchase(purchase, proof)
    }

    /// A one-time purchase as Google has it now, paid or not. [`verify`](Self::verify)
    /// refuses one that is not paid; this says why. Writes nothing.
    pub async fn one_time(
        &self,
        catalog: &Catalog,
        proof: &PurchaseProof,
    ) -> Result<StorePurchase, VerifyError> {
        checked_proof(proof)?;
        let (product, product_id) = sold(catalog, &proof.product)?;
        if product.kind != PurchaseKind::OneTime {
            return Err(VerifyError::Rejected);
        }
        let purchase: ProductPurchase = self
            .get(&["purchases", "products", product_id, "tokens", &proof.token])
            .await?;
        store_purchase(purchase, proof)
    }

    /// [`verify`](Self::verify) for a subscription, with all Google says.
    pub async fn verify_subscription(
        &self,
        catalog: &Catalog,
        proof: &PurchaseProof,
    ) -> Result<PlaySubscription, VerifyError> {
        checked_proof(proof)?;
        let subscription = self.subscription(catalog, &proof.token).await?;
        if subscription.product != proof.product {
            return Err(VerifyError::Rejected);
        }
        Ok(subscription)
    }

    /// The subscription a purchase token names, as Google has it now.
    pub async fn subscription(
        &self,
        catalog: &Catalog,
        token: &str,
    ) -> Result<PlaySubscription, VerifyError> {
        checked_token(token)?;
        let purchase: SubscriptionPurchase = self
            .get(&["purchases", "subscriptionsv2", "tokens", token])
            .await?;
        subscription_state(catalog, purchase, token)
    }

    /// Tells Google that a subscription was delivered. Google refunds one that
    /// nobody acknowledges within three days, and the app may be closed before
    /// it gets to. Renewals need none.
    pub async fn acknowledge(
        &self,
        catalog: &Catalog,
        subscription: &PlaySubscription,
    ) -> Result<(), VerifyError> {
        let (_, product_id) = sold(catalog, &subscription.product)?;
        let mut url = self.url(&["purchases", "subscriptions", product_id, "tokens"])?;
        // The verb belongs to the last segment; only the token is escaped.
        url.path_segments_mut()
            .map_err(|_| VerifyError::Configuration("invalid Play endpoint".into()))?
            .push(&format!("{}:acknowledge", subscription.purchase_token));
        let client = http_client()?;
        let access_token = self.access_token(&client).await?;
        let response = client
            .post(url)
            .bearer_auth(access_token)
            .json(&serde_json::json!({}))
            .send()
            .await?;
        answered(response).map(drop)
    }

    /// `.../applications/{package}/{path}`, each part escaped as one segment.
    fn url(&self, path: &[&str]) -> Result<reqwest::Url, VerifyError> {
        let invalid = || VerifyError::Configuration("invalid Play endpoint".into());
        let mut url = reqwest::Url::parse(&format!("{}{APPLICATIONS_PATH}", self.publisher_origin))
            .map_err(|_| invalid())?;
        url.path_segments_mut()
            .map_err(|()| invalid())?
            .pop_if_empty()
            .push(&self.config.package_name)
            .extend(path);
        Ok(url)
    }

    async fn get<T: serde::de::DeserializeOwned>(&self, path: &[&str]) -> Result<T, VerifyError> {
        let url = self.url(path)?;
        let client = http_client()?;
        let access_token = self.access_token(&client).await?;
        let response = client.get(url).bearer_auth(access_token).send().await?;
        Ok(answered(response)?.json().await?)
    }

    async fn access_token(&self, client: &reqwest::Client) -> Result<String, VerifyError> {
        #[derive(Serialize)]
        struct Claims<'a> {
            iss: &'a str,
            scope: &'static str,
            aud: &'static str,
            iat: i64,
            exp: i64,
        }

        #[derive(Deserialize)]
        struct TokenResponse {
            access_token: String,
        }

        let now = now_unix();
        let assertion = jwt::rs256(
            &Claims {
                iss: &self.config.service_account_email,
                scope: PUBLISHER_SCOPE,
                aud: TOKEN_URL,
                iat: now,
                exp: now + 3600,
            },
            &self.config.private_key_pem,
        )?;
        let response = client
            .post(&self.token_url)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", assertion.as_str()),
            ])
            .send()
            .await?;
        if !response.status().is_success() {
            // A refused assertion is a credentials problem, not a purchase one.
            return Err(VerifyError::Configuration(format!(
                "Google refused the service account ({})",
                response.status()
            )));
        }
        Ok(response.json::<TokenResponse>().await?.access_token)
    }
}

/// The fields of Google's `ProductPurchase` this check reads.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProductPurchase {
    /// 0 purchased, 1 cancelled, 2 pending.
    purchase_state: Option<i32>,
    order_id: Option<String>,
    obfuscated_external_account_id: Option<String>,
}

/// A Play proof carries the purchase token twice: as the token, and as the
/// transaction id the client keys its checkpoint on.
fn checked_proof(proof: &PurchaseProof) -> Result<(), VerifyError> {
    if proof.provider != Provider::PlayStore || proof.transaction_id != proof.token {
        return Err(VerifyError::InvalidProof);
    }
    checked_token(&proof.token)
}

fn checked_token(token: &str) -> Result<(), VerifyError> {
    if token.is_empty() || token.len() > MAX_TOKEN_LEN {
        return Err(VerifyError::InvalidProof);
    }
    Ok(())
}

/// A product this app sells on Google Play, and its id there.
fn sold<'a>(
    catalog: &'a Catalog,
    product: &ProductKey,
) -> Result<(&'a CatalogProduct, &'a str), VerifyError> {
    catalog
        .get(product)
        .and_then(|product| Some((product, product.play_id.as_deref()?)))
        .ok_or(VerifyError::UnknownProduct)
}

/// Google's answer, or why there is none.
fn answered(response: reqwest::Response) -> Result<reqwest::Response, VerifyError> {
    match response.status() {
        status if status.is_success() => Ok(response),
        // Google answers 400 for a token it never issued, 404 for an
        // unknown purchase or product, 410 for one gone for good.
        reqwest::StatusCode::BAD_REQUEST
        | reqwest::StatusCode::NOT_FOUND
        | reqwest::StatusCode::GONE => Err(VerifyError::NotFound),
        status => Err(VerifyError::Unavailable(format!("Play answered {status}"))),
    }
}

fn verified_purchase(
    purchase: ProductPurchase,
    proof: &PurchaseProof,
) -> Result<VerifiedPurchase, VerifyError> {
    let found = store_purchase(purchase, proof)?;
    match found.standing {
        Standing::Paid => Ok(found.purchase),
        Standing::Pending | Standing::Refunded => Err(VerifyError::Rejected),
    }
}

fn store_purchase(
    purchase: ProductPurchase,
    proof: &PurchaseProof,
) -> Result<StorePurchase, VerifyError> {
    let standing = match purchase.purchase_state {
        Some(0) => Standing::Paid,
        Some(1) => Standing::Refunded,
        Some(2) => Standing::Pending,
        // A missing state is not taken as purchased.
        _ => return Err(VerifyError::Rejected),
    };
    let purchase = VerifiedPurchase {
        provider: Provider::PlayStore,
        product: proof.product.clone(),
        id: proof.token.clone(),
        aliases: purchase
            .order_id
            .filter(|order| !order.is_empty())
            .into_iter()
            .collect(),
        account_token: purchase
            .obfuscated_external_account_id
            .filter(|token| !token.is_empty()),
        expires_at_unix: None,
    };
    Ok(StorePurchase { purchase, standing })
}

/// A subscription's state according to Google.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaySubscription {
    pub product: ProductKey,
    /// The token the purchase is known by. Renewals keep it; signing up
    /// again, or changing the plan, brings a new one.
    pub purchase_token: String,
    /// The token of the subscription this one replaced, if it did.
    pub linked_purchase_token: Option<String>,
    /// The account token the app attached at the purchase.
    pub account_token: Option<String>,
    /// When access ends, a grace period included. In the past while there is
    /// none: on hold, paused, refunded or run out.
    pub expires_at_unix: i64,
    /// It renews at the end of its period.
    pub will_auto_renew: bool,
    /// Google still waits for [`PlayClient::acknowledge`], and refunds the
    /// purchase after three days without it.
    pub needs_acknowledging: bool,
}

impl PlaySubscription {
    /// Whether it grants its product at `now_unix`.
    pub fn is_active_at(&self, now_unix: i64) -> bool {
        now_unix < self.expires_at_unix
    }

    /// As a purchase to grant until it expires.
    pub fn into_verified(self) -> VerifiedPurchase {
        VerifiedPurchase {
            provider: Provider::PlayStore,
            product: self.product,
            id: self.purchase_token,
            aliases: self.linked_purchase_token.into_iter().collect(),
            account_token: self.account_token,
            expires_at_unix: Some(self.expires_at_unix),
        }
    }
}

/// The fields of Google's `SubscriptionPurchaseV2` this check reads.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SubscriptionPurchase {
    #[serde(default)]
    line_items: Vec<SubscriptionLineItem>,
    subscription_state: Option<String>,
    acknowledgement_state: Option<String>,
    linked_purchase_token: Option<String>,
    external_account_identifiers: Option<ExternalAccountIdentifiers>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SubscriptionLineItem {
    product_id: String,
    expiry_time: Option<String>,
    auto_renewing_plan: Option<AutoRenewingPlan>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AutoRenewingPlan {
    #[serde(default)]
    auto_renew_enabled: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExternalAccountIdentifiers {
    obfuscated_external_account_id: Option<String>,
}

/// The app's subscription that Google sells as `product_id`.
fn subscribed<'a>(catalog: &'a Catalog, product_id: &str) -> Option<&'a CatalogProduct> {
    catalog.products().iter().find(|product| {
        product.kind == PurchaseKind::Subscription && product.play_id.as_deref() == Some(product_id)
    })
}

/// Google's states as one question: until when may the person use it?
fn subscription_state(
    catalog: &Catalog,
    purchase: SubscriptionPurchase,
    token: &str,
) -> Result<PlaySubscription, VerifyError> {
    let (item, product) = purchase
        .line_items
        .iter()
        .find_map(|item| Some((item, subscribed(catalog, &item.product_id)?)))
        .ok_or(VerifyError::Rejected)?;
    let paid = match purchase.subscription_state.as_deref() {
        // A cancelled one stays paid for until it runs out, and Google moves
        // the expiry along while a failed payment is in its grace period.
        Some(
            "SUBSCRIPTION_STATE_ACTIVE"
            | "SUBSCRIPTION_STATE_IN_GRACE_PERIOD"
            | "SUBSCRIPTION_STATE_CANCELED",
        ) => true,
        Some(
            "SUBSCRIPTION_STATE_ON_HOLD"
            | "SUBSCRIPTION_STATE_PAUSED"
            | "SUBSCRIPTION_STATE_EXPIRED",
        ) => false,
        // Not paid yet, never paid, or a state this version cannot judge.
        _ => return Err(VerifyError::Rejected),
    };
    let expiry = item
        .expiry_time
        .as_deref()
        .and_then(unix_from_rfc3339)
        .ok_or_else(|| VerifyError::Unavailable("Play named no expiry".into()))?;
    Ok(PlaySubscription {
        product: product.key.clone(),
        purchase_token: token.into(),
        linked_purchase_token: purchase
            .linked_purchase_token
            .filter(|linked| !linked.is_empty() && linked != token),
        account_token: purchase
            .external_account_identifiers
            .and_then(|ids| ids.obfuscated_external_account_id)
            .filter(|token| !token.is_empty()),
        // Paused, a paid period may still be named: it grants nothing.
        expires_at_unix: if paid { expiry } else { expiry.min(now_unix()) },
        will_auto_renew: item
            .auto_renewing_plan
            .as_ref()
            .is_some_and(|plan| plan.auto_renew_enabled),
        needs_acknowledging: purchase.acknowledgement_state.as_deref()
            == Some("ACKNOWLEDGEMENT_STATE_PENDING"),
    })
}

/// The `token` in a notification address's query, or nothing.
pub fn secret_of(query: &str) -> String {
    let mut url = reqwest::Url::parse("http://localhost/").expect("a fixed address");
    url.set_query(Some(query));
    url.query_pairs()
        .find(|(name, _)| name == "token")
        .map(|(_, secret)| secret.into_owned())
        .unwrap_or_default()
}

/// Equal, in a time that does not tell how much of a guess was right.
fn same(expected: &[u8], given: &[u8]) -> bool {
    expected.len() == given.len()
        && expected
            .iter()
            .zip(given)
            .fold(0, |differs, (a, b)| differs | (a ^ b))
            == 0
}

/// Google's timestamps, `2026-12-23T10:00:00.123Z`, as seconds since 1970.
/// `None` for anything that is not one.
fn unix_from_rfc3339(text: &str) -> Option<i64> {
    let number = |range: std::ops::Range<usize>| -> Option<i64> {
        let digits = text.get(range)?;
        digits
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| digits.parse().ok())?
    };
    let bytes = text.as_bytes();
    let marks = [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')];
    if marks.iter().any(|(at, mark)| bytes.get(*at) != Some(mark)) {
        return None;
    }
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute, second) = (number(11..13)?, number(14..16)?, number(17..19)?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let zone = text.get(19..)?;
    let zone = match zone.strip_prefix('.') {
        Some(rest) => rest.trim_start_matches(|digit: char| digit.is_ascii_digit()),
        None => zone,
    };
    let offset = match zone.as_bytes() {
        [b'Z'] => 0,
        [sign @ (b'+' | b'-'), _, _, b':', _, _] => {
            let hours: i64 = zone.get(1..3)?.parse().ok()?;
            let minutes: i64 = zone.get(4..6)?.parse().ok()?;
            (hours * 3600 + minutes * 60) * if *sign == b'+' { 1 } else { -1 }
        }
        _ => return None,
    };
    // Days since 1970 of a Gregorian date, with the year starting in March.
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second - offset)
}

/// What a real-time developer notification asks of the server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotificationAction {
    /// Read this subscription again with [`PlayClient::subscription`].
    Refresh { purchase_token: String },
    /// Nothing to do: a test, another app's, or not about a subscription.
    Ignore(&'static str),
}

/// Cloud Pub/Sub's push request.
#[derive(Deserialize)]
struct PushRequest {
    message: PushMessage,
}

#[derive(Deserialize)]
struct PushMessage {
    /// The notification, as base64 of JSON.
    data: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeveloperNotification {
    package_name: String,
    subscription_notification: Option<TokenNotification>,
    voided_purchase_notification: Option<TokenNotification>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TokenNotification {
    purchase_token: String,
    /// Voided purchases only: 1 a subscription, 2 a one-time product.
    product_type: Option<i32>,
}

impl PlayClient {
    /// Reads a Pub/Sub push body that came with `secret`. What it says is
    /// only a reason to ask Google. An `Err` is a forged or broken delivery,
    /// to answer with a 400.
    pub fn route_notification(
        &self,
        secret: &str,
        body: &[u8],
    ) -> Result<NotificationAction, VerifyError> {
        let notification = self.notification(secret, body)?;
        if notification.package_name != self.config.package_name {
            return Ok(NotificationAction::Ignore("other_app"));
        }
        let voided = notification
            .voided_purchase_notification
            .filter(|voided| voided.product_type == Some(1));
        let Some(about) = notification.subscription_notification.or(voided) else {
            return Ok(NotificationAction::Ignore("no_subscription"));
        };
        checked_token(&about.purchase_token)?;
        Ok(NotificationAction::Refresh {
            purchase_token: about.purchase_token,
        })
    }

    /// The token of a one-time purchase that a notification calls voided
    /// (refunded, or charged back), or `None` when it is about anything else.
    /// As with [`route_notification`](Self::route_notification), only a reason
    /// to ask Google, and an `Err` is a delivery to answer with a 400.
    pub fn voided_one_time(
        &self,
        secret: &str,
        body: &[u8],
    ) -> Result<Option<String>, VerifyError> {
        let notification = self.notification(secret, body)?;
        if notification.package_name != self.config.package_name {
            return Ok(None);
        }
        let voided = notification
            .voided_purchase_notification
            .filter(|voided| voided.product_type == Some(2));
        voided
            .map(|voided| checked_token(&voided.purchase_token).map(|()| voided.purchase_token))
            .transpose()
    }

    /// Opens a push body, once its secret is ours.
    fn notification(
        &self,
        secret: &str,
        body: &[u8],
    ) -> Result<DeveloperNotification, VerifyError> {
        use base64::Engine as _;

        let expected = self.config.notification_secret.as_deref();
        if !expected.is_some_and(|expected| same(expected.as_bytes(), secret.as_bytes())) {
            return Err(VerifyError::InvalidProof);
        }
        let push: PushRequest =
            serde_json::from_slice(body).map_err(|_| VerifyError::InvalidProof)?;
        let data = base64::engine::general_purpose::STANDARD
            .decode(push.message.data)
            .map_err(|_| VerifyError::InvalidProof)?;
        serde_json::from_slice(&data).map_err(|_| VerifyError::InvalidProof)
    }
}

/// A server that plays Google, for this crate's tests.
#[cfg(test)]
pub(crate) mod testing {
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::{PlayClient, PlayConfig, jwt};

    /// A Pub/Sub push body around a notification.
    pub(crate) fn push(notification: serde_json::Value) -> Vec<u8> {
        use base64::Engine as _;
        let data = base64::engine::general_purpose::STANDARD.encode(notification.to_string());
        serde_json::json!({ "message": { "data": data, "messageId": "1" }, "subscription": "s" })
            .to_string()
            .into_bytes()
    }

    #[derive(Clone)]
    pub(crate) struct Google {
        origin: String,
        /// Every request but the sign-ins: `GET /path`.
        pub(crate) asked: Arc<Mutex<Vec<String>>>,
        /// What it answers about any subscription: a status and a body.
        pub(crate) says: Arc<Mutex<(u16, serde_json::Value)>>,
    }

    impl Google {
        pub(crate) async fn start() -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let google = Self {
                origin: format!("http://{}", listener.local_addr().unwrap()),
                asked: Arc::default(),
                says: Arc::new(Mutex::new((404, serde_json::json!({})))),
            };
            let here = google.clone();
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let mut request = Vec::new();
                    let mut chunk = [0; 4096];
                    loop {
                        let read = stream.read(&mut chunk).await.unwrap_or(0);
                        request.extend_from_slice(&chunk[..read]);
                        let text = String::from_utf8_lossy(&request);
                        let whole = text.split_once("\r\n\r\n").is_some_and(|(head, body)| {
                            let length = head
                                .lines()
                                .find_map(|line| {
                                    line.to_ascii_lowercase()
                                        .strip_prefix("content-length: ")?
                                        .parse()
                                        .ok()
                                })
                                .unwrap_or(0);
                            body.len() >= length
                        });
                        if read == 0 || whole {
                            break;
                        }
                    }
                    let text = String::from_utf8_lossy(&request);
                    let line = text
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .trim_end_matches(" HTTP/1.1")
                        .to_string();
                    let (status, body) = if line == "POST /token" {
                        (200, serde_json::json!({ "access_token": "access" }))
                    } else {
                        assert!(
                            text.contains("Bearer access"),
                            "a request without our sign-in"
                        );
                        here.asked.lock().unwrap().push(line.clone());
                        match line.ends_with(":acknowledge") {
                            true => (200, serde_json::json!({})),
                            false => here.says.lock().unwrap().clone(),
                        }
                    };
                    let body = body.to_string();
                    let answer = format!(
                        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    stream.write_all(answer.as_bytes()).await.ok();
                }
            });
            google
        }

        pub(crate) fn client(&self) -> PlayClient {
            PlayClient::against(
                PlayConfig {
                    service_account_email: "verifier@example.iam.gserviceaccount.com".into(),
                    private_key_pem: jwt::testing::RSA_KEY_PEM.into(),
                    package_name: "com.example.game".into(),
                    notification_secret: Some("our-secret".into()),
                },
                &self.origin,
            )
        }

        pub(crate) fn asked(&self) -> Vec<String> {
            std::mem::take(&mut self.asked.lock().unwrap())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proof(token: &str) -> PurchaseProof {
        PurchaseProof {
            provider: Provider::PlayStore,
            product: ProductKey::from("full_game"),
            token: token.into(),
            transaction_id: token.into(),
        }
    }

    fn client() -> PlayClient {
        PlayClient::new(PlayConfig {
            service_account_email: "verifier@example.iam.gserviceaccount.com".into(),
            private_key_pem: jwt::testing::RSA_KEY_PEM.into(),
            package_name: "com.example.game".into(),
            notification_secret: Some("our-secret".into()),
        })
    }

    #[test]
    fn a_proof_must_be_a_play_token_matching_its_transaction_id() {
        assert!(checked_proof(&proof("token-1")).is_ok());
        let mut other_store = proof("token-1");
        other_store.provider = Provider::AppStore;
        let mut mismatched = proof("token-1");
        mismatched.transaction_id = "token-2".into();
        for bad in [
            proof(""),
            proof(&"x".repeat(MAX_TOKEN_LEN + 1)),
            other_store,
            mismatched,
        ] {
            assert_eq!(checked_proof(&bad), Err(VerifyError::InvalidProof));
        }
    }

    #[test]
    fn every_part_of_the_purchase_url_is_one_escaped_segment() {
        let url = client()
            .url(&["purchases", "products", "full_game", "tokens", "a/b?c#d"])
            .unwrap();
        assert_eq!(
            url.as_str(),
            "https://androidpublisher.googleapis.com/androidpublisher/v3/applications/com.example.game/purchases/products/full_game/tokens/a%2Fb%3Fc%23d"
        );
    }

    #[test]
    fn only_a_purchased_state_verifies() {
        let purchased = ProductPurchase {
            purchase_state: Some(0),
            order_id: Some("GPA.1234".into()),
            obfuscated_external_account_id: Some("0b5f6c1e-7d2a-4a7e-9b1c-3f8e2d4a6b10".into()),
        };
        let verified = verified_purchase(purchased, &proof("token-1")).unwrap();
        assert_eq!(verified.provider, Provider::PlayStore);
        assert_eq!(verified.id, "token-1");
        assert_eq!(verified.aliases, vec!["GPA.1234".to_string()]);
        assert_eq!(
            verified.account_token.as_deref(),
            Some("0b5f6c1e-7d2a-4a7e-9b1c-3f8e2d4a6b10")
        );
        assert_eq!(verified.expires_at_unix, None);

        for state in [None, Some(1), Some(2)] {
            let purchase = ProductPurchase {
                purchase_state: state,
                ..Default::default()
            };
            assert_eq!(
                verified_purchase(purchase, &proof("token-1")),
                Err(VerifyError::Rejected),
                "{state:?}"
            );
        }
    }

    #[test]
    fn empty_order_and_account_ids_are_dropped() {
        let purchase = ProductPurchase {
            purchase_state: Some(0),
            order_id: Some(String::new()),
            obfuscated_external_account_id: Some(String::new()),
        };
        let verified = verified_purchase(purchase, &proof("token-1")).unwrap();
        assert!(verified.aliases.is_empty());
        assert!(verified.account_token.is_none());
    }

    #[tokio::test]
    async fn products_outside_the_catalog_or_play_are_refused_before_any_request() {
        let catalog = Catalog::new(vec![
            CatalogProduct::new("web_only", PurchaseKind::OneTime).stripe_price("price_1"),
            CatalogProduct::new("membership", PurchaseKind::Subscription).play_id("membership"),
        ])
        .unwrap();
        let mut unknown = proof("token-1");
        unknown.product = ProductKey::from("full_game");
        assert_eq!(
            client().verify(&catalog, &unknown).await,
            Err(VerifyError::UnknownProduct)
        );
        let mut web_only = proof("token-1");
        web_only.product = ProductKey::from("web_only");
        assert_eq!(
            client().verify(&catalog, &web_only).await,
            Err(VerifyError::UnknownProduct)
        );
        // A one-time product is not looked up as a subscription, nor the
        // other way round.
        let mut membership = proof("");
        membership.product = ProductKey::from("membership");
        assert_eq!(
            client().verify(&catalog, &membership).await,
            Err(VerifyError::InvalidProof)
        );
    }

    fn members() -> Catalog {
        Catalog::new(vec![
            CatalogProduct::new("full_game", PurchaseKind::OneTime).play_id("full_game"),
            CatalogProduct::new("membership", PurchaseKind::Subscription).play_id("app.annual"),
        ])
        .unwrap()
    }

    /// Google's answer about a yearly subscription, in the documented shape.
    fn answer(state: &str, expiry: &str) -> serde_json::Value {
        serde_json::json!({
            "kind": "androidpublisher#subscriptionPurchaseV2",
            "regionCode": "US",
            "startTime": "2026-01-01T00:00:00Z",
            "subscriptionState": state,
            "acknowledgementState": "ACKNOWLEDGEMENT_STATE_ACKNOWLEDGED",
            "externalAccountIdentifiers": {},
            "etag": "not read",
            "lineItems": [{
                "productId": "app.annual",
                "expiryTime": expiry,
                "latestSuccessfulOrderId": "GPA.1234",
                "autoRenewingPlan": { "autoRenewEnabled": true }
            }]
        })
    }

    fn state(answer: serde_json::Value) -> Result<PlaySubscription, VerifyError> {
        subscription_state(
            &members(),
            serde_json::from_value(answer).unwrap(),
            "token-1",
        )
    }

    #[test]
    fn a_subscription_is_owned_while_google_says_it_is_paid() {
        const LATER: &str = "2100-01-01T00:00:00Z";
        let now = now_unix();
        for (google, owned) in [
            ("SUBSCRIPTION_STATE_ACTIVE", true),
            ("SUBSCRIPTION_STATE_IN_GRACE_PERIOD", true),
            // Turned off, but the year is paid.
            ("SUBSCRIPTION_STATE_CANCELED", true),
            ("SUBSCRIPTION_STATE_ON_HOLD", false),
            ("SUBSCRIPTION_STATE_PAUSED", false),
            ("SUBSCRIPTION_STATE_EXPIRED", false),
        ] {
            let subscription = state(answer(google, LATER)).unwrap();
            assert_eq!(subscription.is_active_at(now), owned, "{google}");
            assert_eq!(subscription.product, ProductKey::from("membership"));
        }
        let over = state(answer(
            "SUBSCRIPTION_STATE_CANCELED",
            "2026-01-02T00:00:00Z",
        ))
        .unwrap();
        assert!(!over.is_active_at(now));
        for unpaid in [
            "SUBSCRIPTION_STATE_PENDING",
            "SUBSCRIPTION_STATE_PENDING_PURCHASE_CANCELED",
            "SUBSCRIPTION_STATE_UNSPECIFIED",
            "SUBSCRIPTION_STATE_OF_THE_FUTURE",
        ] {
            assert_eq!(state(answer(unpaid, LATER)), Err(VerifyError::Rejected));
        }
    }

    #[test]
    fn what_google_leaves_out_or_adds_never_grants_anything() {
        let good = || answer("SUBSCRIPTION_STATE_ACTIVE", "2100-01-01T00:00:00Z");
        let mut other_product = good();
        other_product["lineItems"][0]["productId"] = "full_game".into();
        assert_eq!(state(other_product), Err(VerifyError::Rejected));
        let mut nothing = good();
        nothing["lineItems"] = serde_json::json!([]);
        assert_eq!(state(nothing), Err(VerifyError::Rejected));
        let mut no_state = good();
        no_state
            .as_object_mut()
            .unwrap()
            .remove("subscriptionState");
        assert_eq!(state(no_state), Err(VerifyError::Rejected));
        for expiry in ["", "soon", "2100-13-01T00:00:00Z", "2100-01-01"] {
            let mut odd = good();
            odd["lineItems"][0]["expiryTime"] = expiry.into();
            assert!(state(odd).unwrap_err().is_retryable(), "{expiry}");
        }

        let mut details = good();
        details["acknowledgementState"] = "ACKNOWLEDGEMENT_STATE_PENDING".into();
        details["linkedPurchaseToken"] = "token-0".into();
        details["externalAccountIdentifiers"]["obfuscatedExternalAccountId"] = "account".into();
        details["lineItems"][0]["autoRenewingPlan"] = serde_json::json!({});
        let details = state(details).unwrap();
        assert!(details.needs_acknowledging && !details.will_auto_renew);
        assert_eq!(details.linked_purchase_token.as_deref(), Some("token-0"));
        assert_eq!(details.account_token.as_deref(), Some("account"));
        let verified = details.into_verified();
        assert_eq!(
            (verified.id.as_str(), verified.aliases),
            ("token-1", vec!["token-0".to_string()])
        );
    }

    #[test]
    fn google_s_timestamps_are_read_to_the_second() {
        for (text, unix) in [
            ("1970-01-01T00:00:00Z", 0),
            ("2000-02-29T12:00:00Z", 951_825_600),
            ("2014-10-02T15:01:23Z", 1_412_262_083),
            ("2014-10-02T15:01:23.045123456Z", 1_412_262_083),
            ("2014-10-02T15:01:23+05:30", 1_412_242_283),
            ("2026-12-31T23:59:59Z", 1_798_761_599),
            ("2100-03-01T00:00:00Z", 4_107_542_400),
        ] {
            assert_eq!(unix_from_rfc3339(text), Some(unix), "{text}");
        }
        for text in [
            "",
            "2014",
            "2014-10-02 15:01:23Z",
            "2014-10-02T15:01:23",
            "2014-10-02T24:01:23Z",
            "-014-10-02T15:01:23Z",
            "2014-10-02T15:01:23Zulu",
            "2014-10-02T15:01:2éZ",
        ] {
            assert_eq!(unix_from_rfc3339(text), None, "{text}");
        }
    }

    fn push(notification: serde_json::Value) -> Vec<u8> {
        testing::push(notification)
    }

    #[test]
    fn a_notification_only_counts_with_our_secret_and_for_our_app() {
        let renewed = push(serde_json::json!({
            "version": "1.0", "packageName": "com.example.game", "eventTimeMillis": "1",
            "subscriptionNotification": { "version": "1.0", "notificationType": 2, "purchaseToken": "token-1" }
        }));
        let refresh = NotificationAction::Refresh {
            purchase_token: "token-1".into(),
        };
        assert_eq!(
            client().route_notification("our-secret", &renewed),
            Ok(refresh.clone())
        );
        for wrong in ["", "our-secre", "our-secret ", "Our-secret"] {
            assert_eq!(
                client().route_notification(wrong, &renewed),
                Err(VerifyError::InvalidProof)
            );
        }
        // Without a secret of our own nothing gets in, not even an empty one.
        let mut open = client();
        open.config.notification_secret = None;
        assert!(open.route_notification("", &renewed).is_err());

        let voided = |kind: i32| {
            push(serde_json::json!({
                "packageName": "com.example.game",
                "voidedPurchaseNotification": { "purchaseToken": "token-1", "orderId": "GPA.1", "productType": kind, "refundType": 1 }
            }))
        };
        assert_eq!(
            client().route_notification("our-secret", &voided(1)),
            Ok(refresh)
        );
        for (nothing, why) in [
            (voided(2), "no_subscription"),
            (
                push(
                    serde_json::json!({ "packageName": "com.example.game", "testNotification": { "version": "1.0" } }),
                ),
                "no_subscription",
            ),
            (
                push(
                    serde_json::json!({ "packageName": "com.example.other", "subscriptionNotification": { "purchaseToken": "token-1" } }),
                ),
                "other_app",
            ),
        ] {
            assert_eq!(
                client().route_notification("our-secret", &nothing),
                Ok(NotificationAction::Ignore(why))
            );
        }
        for broken in [
            &b""[..],
            b"{}",
            br#"{"message":{"data":"%"}}"#,
            br#"{"message":{"data":"e30="}}"#,
        ] {
            assert!(client().route_notification("our-secret", broken).is_err());
        }
    }

    #[test]
    fn the_secret_is_read_from_the_address() {
        assert_eq!(secret_of("token=a%2Bb&x=1"), "a+b");
        assert_eq!(secret_of("x=1&token=abc"), "abc");
        assert_eq!(secret_of(""), "");
    }

    #[test]
    fn the_private_key_never_reaches_debug_output() {
        let debug = format!("{:?}", client());
        assert!(debug.contains("[redacted]"));
        assert!(!debug.contains("PRIVATE KEY"));
        assert!(!debug.contains("our-secret"));
    }
}
