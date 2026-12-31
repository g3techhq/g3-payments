//! `g3-payments-server`: Stripe Checkout, App Store and Google Play purchases,
//! and license keys for apps with no server of their own, several apps per
//! process (feature `standalone`).
//!
//! Configured from the environment, so it fits the same settings files as
//! the other g3 servers:
//!
//! | Variable | |
//! | --- | --- |
//! | `PUBLIC_URL` | the server's origin, such as `https://pay.g3tech.net` |
//! | `PORT` | default `8080` |
//! | `CLIENT_IP_HEADER` | the header your proxy writes the visitor's address in, such as `CF-Connecting-IP`; without it, only the limits for everybody together hold |
//! | `SURREALDB_HOST`, `SURREALDB_USER`, `SURREALDB_PASSWORD`, `SURREALDB_NAMESPACE`, `SURREALDB_NAME` | the database |
//! | `STRIPE_SECRET_KEY` | one Stripe account for every app |
//! | `G3_PAYMENTS_APPS` | the app ids, comma separated: `skicut,tally` |
//!
//! and for each app, its id in upper case with `-` as `_` (`TALLY_...`):
//!
//! | Variable | |
//! | --- | --- |
//! | `<APP>_NAME` | shown on the buy and thanks pages (default: the id) |
//! | `<APP>_PRODUCT` | the product key a license buys (default `<app>_full`) |
//! | `<APP>_STRIPE_PRICE` | its one-time Stripe price |
//! | `<APP>_STRIPE_WEBHOOK_SECRET` | the signing secret of that app's webhook endpoint |
//! | `<APP>_LICENSE_SIGNING_KEY` | the Ed25519 seed, from `g3-payments-server gen-key` |
//! | `<APP>_MACHINE_LIMIT` | machines per key (default 3) |
//!
//! An app sold in the App Store or Google Play too gives those buyers a key
//! as well. Set all of a store's settings for an app, or none of them. The
//! account's own, once for every app:
//!
//! | Variable | |
//! | --- | --- |
//! | `APP_STORE_ISSUER_ID`, `APP_STORE_KEY_ID`, `APP_STORE_PRIVATE_KEY` | an In-App Purchase key from App Store Connect |
//! | `GOOGLE_PLAY_SERVICE_ACCOUNT_EMAIL`, `GOOGLE_PLAY_PRIVATE_KEY` | a service account with access in Play Console |
//!
//! and each app's:
//!
//! | Variable | |
//! | --- | --- |
//! | `<APP>_APP_STORE_PRODUCT_ID` | its non-consumable product |
//! | `<APP>_APP_STORE_BUNDLE_ID` | its bundle id |
//! | `<APP>_APP_STORE_APP_APPLE_ID` | its Apple ID, a number (optional: checked on notifications when set) |
//! | `<APP>_GOOGLE_PLAY_PRODUCT_ID` | its one-time product |
//! | `<APP>_GOOGLE_PLAY_PACKAGE_NAME` | its package name |
//! | `<APP>_GOOGLE_PLAY_NOTIFICATION_SECRET` | what its notification address ends in |
//!
//! Routes: `GET /healthz`; `GET /apps/{app}/buy` (starts Checkout for a new
//! key), `GET /apps/{app}/thanks` (shows the key once paid); `POST
//! /api/v1/apps/{app}/stripe_webhooks`, `/app_store_notifications` and
//! `/play_notifications?token=<secret>`; and the license routes of
//! [`license_keys::routes`](super::license_keys::routes).

use std::{collections::BTreeMap, sync::Arc};

use axum::{
    Router,
    body::Bytes,
    extract::{Path, Query, RawQuery, State},
    http::{HeaderMap, StatusCode, header},
    middleware::from_fn_with_state,
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};

use g3_auth::rate_limit::{self, KeyBy, Limit, RateLimits};

use super::{
    app_store::{AppStoreClient, AppStoreConfig},
    license_keys::{self, LicenseApp, LicenseSigner, generate_key},
    play::{self, PlayClient, PlayConfig},
    service::{PaymentsService, WebhookFailure, WebhookOutcome},
    stripe::{CheckoutRequest, StripeClient, StripeConfig},
    surreal::SurrealStore,
};
use crate::{
    catalog::{Catalog, CatalogProduct, PurchaseKind},
    entitlements::ProductKey,
};

/// One app on the server, with its store.
pub type App = LicenseApp<SurrealStore, SurrealStore>;

/// Who answers a buyer something went wrong for.
const SUPPORT: &str = "support@g3tech.net";

/// Everything the routes need.
pub struct Server {
    pub public_url: String,
    pub apps: Arc<BTreeMap<String, App>>,
    /// Each app's Stripe client, for the thanks page's lookup.
    pub stripe: BTreeMap<String, StripeClient>,
    limits: Arc<RateLimits>,
    /// For the readiness check.
    pub db: surrealdb::Surreal<surrealdb::engine::any::Any>,
}

/// The settings for one app, before the database is connected.
#[derive(Clone, Debug)]
pub struct AppConfig {
    pub id: String,
    pub name: String,
    pub product: String,
    pub stripe_price: String,
    pub webhook_secret: String,
    pub signing_key: String,
    pub machine_limit: u32,
}

/// The server's settings.
#[derive(Clone, Debug)]
pub struct Config {
    pub public_url: String,
    pub port: u16,
    /// Where the proxy writes the visitor's address.
    pub client_ip_header: Option<String>,
    pub stripe_secret: String,
    pub apps: Vec<AppConfig>,
}

/// The app stores one app is sold in, besides Stripe.
#[derive(Clone, Debug, Default)]
pub struct AppStores {
    pub app_store: Option<AppStoreListing>,
    pub play: Option<PlayListing>,
}

/// An app's license in the App Store.
#[derive(Clone, Debug)]
pub struct AppStoreListing {
    /// The non-consumable product.
    pub product_id: String,
    pub config: AppStoreConfig,
}

/// An app's license in Google Play.
#[derive(Clone, Debug)]
pub struct PlayListing {
    /// The one-time product.
    pub product_id: String,
    pub config: PlayConfig,
}

fn var(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// An app's id as its variables begin: `my-app` is `MY_APP`.
fn prefix(id: &str) -> String {
    id.to_ascii_uppercase().replace('-', "_")
}

/// Every one of `names`, or `None` when an app sets none of its `own` (the
/// first of them). Names what is missing when it sets only some.
fn all_or_none<const N: usize>(
    var: &impl Fn(&str) -> Option<String>,
    names: [String; N],
    own: usize,
    missing: &mut Vec<String>,
) -> Option<[String; N]> {
    let values = names.each_ref().map(|name| var(name));
    if values[..own].iter().all(Option::is_none) {
        return None;
    }
    let absent = names
        .iter()
        .zip(&values)
        .filter(|(_, value)| value.is_none());
    missing.extend(absent.map(|(name, _)| name.clone()));
    // A PEM key fits on one line of a settings file with `\n` in it.
    Some(values.map(|value| value.unwrap_or_default().replace("\\n", "\n")))
}

fn required(name: &str, missing: &mut Vec<String>) -> String {
    var(name).unwrap_or_else(|| {
        missing.push(name.to_string());
        String::new()
    })
}

impl Config {
    /// Reads the environment, naming every missing variable at once.
    pub fn from_env() -> Result<Self, String> {
        let mut missing = Vec::new();
        let public_url = required("PUBLIC_URL", &mut missing)
            .trim_end_matches('/')
            .to_string();
        let port = var("PORT").and_then(|p| p.parse().ok()).unwrap_or(8080);
        let stripe_secret = required("STRIPE_SECRET_KEY", &mut missing);
        let ids = required("G3_PAYMENTS_APPS", &mut missing);
        let mut apps = Vec::new();
        for id in ids.split(',').map(str::trim).filter(|id| !id.is_empty()) {
            if !id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(format!(
                    "app id {id:?} must be lower-case letters, digits and -"
                ));
            }
            let prefix = prefix(id);
            let machine_limit = match var(&format!("{prefix}_MACHINE_LIMIT")) {
                Some(limit) => limit
                    .parse()
                    .map_err(|_| format!("{prefix}_MACHINE_LIMIT must be a whole number"))?,
                None => 3,
            };
            apps.push(AppConfig {
                id: id.to_string(),
                name: var(&format!("{prefix}_NAME")).unwrap_or_else(|| id.to_string()),
                product: var(&format!("{prefix}_PRODUCT"))
                    .unwrap_or_else(|| format!("{}_full", id.replace('-', "_"))),
                stripe_price: required(&format!("{prefix}_STRIPE_PRICE"), &mut missing),
                webhook_secret: required(&format!("{prefix}_STRIPE_WEBHOOK_SECRET"), &mut missing),
                signing_key: required(&format!("{prefix}_LICENSE_SIGNING_KEY"), &mut missing),
                machine_limit,
            });
        }
        if !missing.is_empty() {
            return Err(format!("not set: {}", missing.join(", ")));
        }
        if apps.is_empty() {
            return Err("G3_PAYMENTS_APPS names no apps".into());
        }
        Ok(Self {
            public_url,
            port,
            client_ip_header: var("CLIENT_IP_HEADER"),
            stripe_secret,
            apps,
        })
    }
}

impl Config {
    /// The app stores each app is sold in, by app id, from the environment.
    /// An app with no store settings is not in it.
    pub fn stores_from_env(&self) -> Result<BTreeMap<String, AppStores>, String> {
        self.stores(var)
    }

    fn stores(
        &self,
        var: impl Fn(&str) -> Option<String>,
    ) -> Result<BTreeMap<String, AppStores>, String> {
        let mut missing = Vec::new();
        let mut stores = BTreeMap::new();
        for app in &self.apps {
            let prefix = prefix(&app.id);
            let apple_id = format!("{prefix}_APP_STORE_APP_APPLE_ID");
            let app_apple_id = var(&apple_id)
                .map(|id| {
                    id.parse()
                        .map_err(|_| format!("{apple_id} must be a number"))
                })
                .transpose()?;
            let app_store = all_or_none(
                &var,
                [
                    format!("{prefix}_APP_STORE_PRODUCT_ID"),
                    format!("{prefix}_APP_STORE_BUNDLE_ID"),
                    "APP_STORE_ISSUER_ID".into(),
                    "APP_STORE_KEY_ID".into(),
                    "APP_STORE_PRIVATE_KEY".into(),
                ],
                2,
                &mut missing,
            )
            .map(
                |[product_id, bundle_id, issuer_id, key_id, private_key_pem]| AppStoreListing {
                    product_id,
                    config: AppStoreConfig {
                        issuer_id,
                        key_id,
                        private_key_pem,
                        bundle_id,
                        app_apple_id,
                    },
                },
            );
            if app_store.is_none() && app_apple_id.is_some() {
                missing.push(format!("{prefix}_APP_STORE_PRODUCT_ID"));
                missing.push(format!("{prefix}_APP_STORE_BUNDLE_ID"));
            }
            let play = all_or_none(
                &var,
                [
                    format!("{prefix}_GOOGLE_PLAY_PRODUCT_ID"),
                    format!("{prefix}_GOOGLE_PLAY_PACKAGE_NAME"),
                    format!("{prefix}_GOOGLE_PLAY_NOTIFICATION_SECRET"),
                    "GOOGLE_PLAY_SERVICE_ACCOUNT_EMAIL".into(),
                    "GOOGLE_PLAY_PRIVATE_KEY".into(),
                ],
                3,
                &mut missing,
            )
            .map(
                |[
                    product_id,
                    package_name,
                    secret,
                    service_account_email,
                    private_key_pem,
                ]| {
                    PlayListing {
                        product_id,
                        config: PlayConfig {
                            service_account_email,
                            private_key_pem,
                            package_name,
                            notification_secret: Some(secret),
                        },
                    }
                },
            );
            if app_store.is_some() || play.is_some() {
                stores.insert(app.id.clone(), AppStores { app_store, play });
            }
        }
        if !missing.is_empty() {
            missing.sort();
            missing.dedup();
            return Err(format!("not set: {}", missing.join(", ")));
        }
        let listings = || stores.values();
        if listings()
            .filter_map(|app| app.app_store.as_ref())
            .any(|listing| !listing.config.has_usable_key())
        {
            return Err("APP_STORE_PRIVATE_KEY is not a P-256 private key in PEM form".into());
        }
        if listings()
            .filter_map(|app| app.play.as_ref())
            .any(|listing| !listing.config.has_usable_key())
        {
            return Err("GOOGLE_PLAY_PRIVATE_KEY is not an RSA private key in PEM form".into());
        }
        Ok(stores)
    }
}

impl Server {
    /// Builds every app's service over `db`, for apps sold through Stripe only.
    pub fn new(
        config: &Config,
        db: surrealdb::Surreal<surrealdb::engine::any::Any>,
    ) -> Result<Self, String> {
        Self::with_stores(config, &BTreeMap::new(), db)
    }

    /// Builds every app's service over `db`, with the app stores each is sold
    /// in ([`Config::stores_from_env`]).
    pub fn with_stores(
        config: &Config,
        stores: &BTreeMap<String, AppStores>,
        db: surrealdb::Surreal<surrealdb::engine::any::Any>,
    ) -> Result<Self, String> {
        let mut apps = BTreeMap::new();
        let mut clients = BTreeMap::new();
        for app in &config.apps {
            let AppStores { app_store, play } = stores.get(&app.id).cloned().unwrap_or_default();
            let mut product = CatalogProduct::new(app.product.as_str(), PurchaseKind::OneTime)
                .stripe_price(app.stripe_price.as_str());
            if let Some(listing) = &app_store {
                product = product.app_store_id(listing.product_id.as_str());
            }
            if let Some(listing) = &play {
                product = product.play_id(listing.product_id.as_str());
            }
            let catalog =
                Catalog::new(vec![product]).map_err(|error| format!("{}: {error:?}", app.id))?;
            let stripe = StripeClient::new(StripeConfig {
                secret_key: config.stripe_secret.clone(),
                webhook_secret: app.webhook_secret.clone(),
                app: app.id.clone(),
            });
            clients.insert(app.id.clone(), stripe.clone());
            let store = SurrealStore::new(db.clone(), app.id.as_str());
            let mut service = PaymentsService::new(catalog, store.clone()).with_stripe(stripe);
            if let Some(listing) = app_store {
                service = service.with_app_store(AppStoreClient::new(listing.config));
            }
            if let Some(listing) = play {
                service = service.with_play(PlayClient::new(listing.config));
            }
            apps.insert(
                app.id.clone(),
                LicenseApp {
                    id: app.id.clone(),
                    name: app.name.clone(),
                    product: ProductKey::new(app.product.as_str()),
                    machine_limit: app.machine_limit,
                    signer: LicenseSigner::from_seed(&app.signing_key)
                        .map_err(|error| format!("{}: {error}", app.id))?,
                    service,
                    activations: store,
                },
            );
        }
        Ok(Self {
            public_url: config.public_url.clone(),
            limits: limits(config.client_ip_header.as_deref()),
            apps: Arc::new(apps),
            stripe: clients,
            db,
        })
    }

    /// Every route.
    pub fn router(self) -> Router {
        let licenses = license_keys::routes(self.apps.clone());
        let limits = Arc::clone(&self.limits);
        let state = Arc::new(self);
        Router::new()
            .route("/healthz", get(|| async { "ok" }))
            .route("/api/v1/health/ready", get(ready))
            .route("/", get(home))
            .route("/apps/{app}/buy", get(buy))
            .route("/apps/{app}/thanks", get(thanks))
            .route("/apps/{app}/cancelled", get(cancelled))
            .route("/api/v1/apps/{app}/stripe_webhooks", post(webhook))
            .route(
                "/api/v1/apps/{app}/app_store_notifications",
                post(app_store_notification),
            )
            .route(
                "/api/v1/apps/{app}/play_notifications",
                post(play_notification),
            )
            .with_state(state)
            .nest("/api/v1", licenses)
            .layer(from_fn_with_state(limits, rate_limit::enforce))
    }
}

/// How often visitors may ask for what costs a call to Stripe, Apple or Google.
/// Each account there has one quota for every app, so a loop over one page could
/// stop all of them. What everybody together may do stays below those quotas, and
/// what one address or network may do far below that, so nobody uses it up alone.
fn limits(client_ip_header: Option<&str>) -> Arc<RateLimits> {
    const BUY: &[&str] = &["/apps/{app}/buy", "/apps/{app}/thanks"];
    const CLAIM: &[&str] = &["/api/v1/apps/{app}/licenses/claim"];
    let limits = RateLimits::new()
        // Stripe takes 100 calls a second.
        .limit(Limit::per_minute(BUY, KeyBy::Global, 3_000))
        // Google Play takes 200,000 a day, and a claim is two.
        .limit(Limit::per_hour(CLAIM, KeyBy::Global, 4_000));
    let Some(header) = client_ip_header else {
        // All visitors would share what one may do.
        tracing::warn!("client_ip_header_not_set");
        return limits.shared();
    };
    limits
        .client_ip_header(header)
        .limit(Limit::per_hour(BUY, KeyBy::ClientIp, 60))
        .limit(Limit::per_hour(CLAIM, KeyBy::ClientIp, 30))
        .shared()
}

type Shared = State<Arc<Server>>;

/// Ready once the database answers.
async fn ready(State(server): Shared) -> StatusCode {
    match server.db.query("RETURN 1;").await {
        Ok(_) => StatusCode::OK,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn page(title: &str, body: &str) -> Html<String> {
    Html(format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>{title}</title><style>\
         body{{font:16px/1.5 system-ui,sans-serif;max-width:36rem;margin:3rem auto;padding:0 1rem;color:#1c1c1e;background:#fff}}\
         @media (prefers-color-scheme:dark){{body{{color:#f2f2f7;background:#1c1c1e}}code{{background:#2c2c2e}}}}\
         code{{display:block;font-size:1.25rem;padding:.75rem 1rem;border-radius:.5rem;background:#f2f2f7;user-select:all;word-break:break-all}}\
         </style></head><body>{body}</body></html>",
        title = escape(title),
    ))
}

async fn home(State(server): Shared) -> Html<String> {
    let names: Vec<String> = server
        .apps
        .values()
        .map(|app| format!("<li>{}</li>", escape(&app.name)))
        .collect();
    page(
        "g3tech payments",
        &format!(
            "<h1>g3tech payments</h1><p>Licenses for:</p><ul>{}</ul>",
            names.join("")
        ),
    )
}

/// The purchase of `key`.
fn checkout_for(key: String, app: &App, public_url: &str) -> CheckoutRequest {
    let base = format!("{public_url}/apps/{}", app.id);
    CheckoutRequest {
        product: app.product.clone(),
        user: key.clone(),
        customer: None,
        success_url: format!("{base}/thanks?session_id={{CHECKOUT_SESSION_ID}}"),
        cancel_url: format!("{base}/cancelled"),
        automatic_tax: false,
        metadata: BTreeMap::new(),
        // On Stripe's receipt, so a buyer who closes the page still has it.
        params: BTreeMap::from([(
            "payment_intent_data[description]".into(),
            format!("{} license key: {key}. Questions: {SUPPORT}", app.name),
        )]),
        idempotency_key: format!("license-{key}"),
    }
}

async fn buy(State(server): Shared, Path(app_id): Path<String>) -> Response {
    let Some(app) = server.apps.get(&app_id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let request = checkout_for(generate_key(&app.id), app, &server.public_url);
    match app.service.checkout(request).await {
        Ok(session) => Redirect::to(&session.url).into_response(),
        Err(error) => {
            tracing::error!(app = %app.id, %error, "checkout_failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                page(
                    "Try again",
                    "<h1>Checkout is unavailable</h1><p>Please try again in a few minutes.</p>",
                ),
            )
                .into_response()
        }
    }
}

#[derive(serde::Deserialize)]
struct ThanksQuery {
    session_id: String,
}

async fn thanks(
    State(server): Shared,
    Path(app_id): Path<String>,
    Query(query): Query<ThanksQuery>,
) -> Response {
    let Some(app) = server.apps.get(&app_id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(stripe) = server.stripe.get(&app.id) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let name = escape(&app.name);
    let status = match stripe.checkout_status(&query.session_id).await {
        Ok(status) if status.app.as_deref() == Some(app.id.as_str()) => status,
        Ok(_) => return StatusCode::NOT_FOUND.into_response(),
        Err(error) => {
            tracing::warn!(app = %app.id, %error, "checkout_lookup_failed");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                page("Try again", "<h1>One moment</h1><p>We couldn't look up your purchase. Reload this page in a minute.</p>"),
            )
                .into_response();
        }
    };
    let (Some(key), true) = (status.user, status.paid) else {
        return page(
            "Payment processing",
            &format!("<h1>Thanks!</h1><p>Your payment for {name} is still processing. Reload this page in a few minutes to get your license key. \
             If it doesn't come, write to {SUPPORT}.</p>"),
        )
        .into_response();
    };
    (
        [(header::CACHE_CONTROL, "no-store")],
        page(
            &format!("Your {name} license"),
            &format!(
                "<h1>Thanks for buying {name}!</h1><p>Your license key:</p><code>{}</code>\
                 <p>In {name}, open <b>About</b>, choose <b>Enter license key</b>, and paste it. \
                 It works on {}. Keep this key somewhere safe. If you lose it, or something goes wrong, write to \
                 <a href=\"mailto:{SUPPORT}\">{SUPPORT}</a>.</p>",
                escape(&key),
                devices(app.machine_limit),
            ),
        ),
    )
        .into_response()
}

/// How many devices one key is for.
fn devices(limit: u32) -> String {
    match limit {
        1 => "one device".into(),
        _ => format!("up to {limit} devices"),
    }
}

async fn cancelled(State(server): Shared, Path(app_id): Path<String>) -> Response {
    let Some(app) = server.apps.get(&app_id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    page(
        "Checkout cancelled",
        &format!(
            "<h1>No charge made</h1><p>You can keep using {} and buy whenever you're ready.</p>",
            escape(&app.name)
        ),
    )
    .into_response()
}

async fn webhook(
    State(server): Shared,
    Path(app_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let Some(app) = server.apps.get(&app_id) else {
        return StatusCode::NOT_FOUND;
    };
    let Some(signature) = headers
        .get("stripe-signature")
        .and_then(|value| value.to_str().ok())
    else {
        return StatusCode::BAD_REQUEST;
    };
    match app.service.handle_stripe_webhook(&body, signature).await {
        Ok(outcome) => {
            tracing::info!(app = %app.id, ?outcome, "stripe_webhook");
            StatusCode::OK
        }
        Err(WebhookFailure::Rejected) => StatusCode::BAD_REQUEST,
        Err(WebhookFailure::Retry(error)) => {
            tracing::error!(app = %app.id, %error, "stripe_webhook_failed");
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

/// The answer to a store's notification, logged like Stripe's.
fn notified(
    app: &App,
    store: &'static str,
    result: Result<WebhookOutcome, WebhookFailure>,
) -> StatusCode {
    match result {
        Ok(outcome) => {
            tracing::info!(app = %app.id, store, ?outcome, "store_notification");
            StatusCode::OK
        }
        Err(WebhookFailure::Rejected) => StatusCode::BAD_REQUEST,
        Err(WebhookFailure::Retry(error)) => {
            tracing::error!(app = %app.id, store, %error, "store_notification_failed");
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct AppStoreNotification {
    signed_payload: String,
}

/// An App Store Server Notification V2: a refund, or a refund taken back.
async fn app_store_notification(
    State(server): Shared,
    Path(app_id): Path<String>,
    body: Bytes,
) -> StatusCode {
    let Some(app) = sold_in(&server, &app_id, |product| product.app_store_id.is_some()) else {
        return StatusCode::NOT_FOUND;
    };
    let Ok(notification) = serde_json::from_slice::<AppStoreNotification>(&body) else {
        return StatusCode::BAD_REQUEST;
    };
    let payload = &notification.signed_payload;
    let result = app.service.handle_app_store_notification(payload).await;
    notified(app, "app_store", result)
}

/// A Google Play real-time developer notification: a voided purchase.
async fn play_notification(
    State(server): Shared,
    Path(app_id): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> StatusCode {
    let Some(app) = sold_in(&server, &app_id, |product| product.play_id.is_some()) else {
        return StatusCode::NOT_FOUND;
    };
    let secret = play::secret_of(query.as_deref().unwrap_or_default());
    let result = app.service.handle_play_notification(&secret, &body).await;
    notified(app, "play_store", result)
}

/// The app, if this server sells it in the store `listed` asks about.
fn sold_in<'a>(
    server: &'a Server,
    app_id: &str,
    listed: impl Fn(&CatalogProduct) -> bool,
) -> Option<&'a App> {
    let app = server.apps.get(app_id)?;
    app.service
        .catalog()
        .products()
        .iter()
        .any(listed)
        .then_some(app)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use base64::Engine;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use crate::{
        entitlements::{EntitlementStatus, Provider},
        license::file::LicenseClaims,
        server::{
            play::testing::{Google, push},
            store::{PurchaseRecord, Store},
        },
    };

    fn config() -> Config {
        Config {
            public_url: "https://pay.example.com".into(),
            port: 0,
            client_ip_header: Some("cf-connecting-ip".into()),
            stripe_secret: "sk_test_x".into(),
            apps: vec![AppConfig {
                id: "tally".into(),
                name: "Tally".into(),
                product: "tally_full".into(),
                stripe_price: "price_tally".into(),
                webhook_secret: "whsec_x".into(),
                signing_key: base64::engine::general_purpose::STANDARD.encode([5u8; 32]),
                machine_limit: 2,
            }],
        }
    }

    async fn server() -> (Router, Arc<BTreeMap<String, App>>) {
        let db = surrealdb::engine::any::connect("mem://").await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        SurrealStore::apply_schema(&db).await.unwrap();
        let server = Server::new(&config(), db).unwrap();
        let apps = server.apps.clone();
        (server.router(), apps)
    }

    async fn post(
        router: &Router,
        path: &str,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let response = router
            .clone()
            .oneshot(
                axum::http::Request::post(path)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    #[tokio::test]
    async fn the_receipt_carries_the_key() {
        let (_, apps) = server().await;
        let request = checkout_for("TALLY-1".into(), &apps["tally"], "https://pay.test");
        assert_eq!(
            request.params["payment_intent_data[description]"],
            "Tally license key: TALLY-1. Questions: support@g3tech.net"
        );
    }

    /// Asks from `address` until refused, `most` times at the most, and says how
    /// often it was let through. For an app that isn't sold, so nothing calls
    /// Stripe or a store.
    async fn let_through(router: &Router, path: &str, address: &str, most: u32) -> u32 {
        for done in 0..most {
            let request = axum::http::Request::builder()
                .method(if path.ends_with("claim") {
                    "POST"
                } else {
                    "GET"
                })
                .uri(path)
                .header("cf-connecting-ip", address)
                .body(Body::empty())
                .unwrap();
            let answer = router.clone().oneshot(request).await.unwrap();
            if answer.status() == StatusCode::TOO_MANY_REQUESTS {
                return done;
            }
        }
        most
    }

    #[test]
    fn the_thanks_page_counts_one_device_and_several() {
        assert_eq!(devices(1), "one device");
        assert_eq!(devices(3), "up to 3 devices");
    }

    #[tokio::test]
    async fn nobody_can_use_up_the_pages_that_ask_a_store() {
        const CLAIM: &str = "/api/v1/apps/other/licenses/claim";
        let (router, _) = server().await;
        // Six addresses, and one network's many: each stops at its own limit.
        for (path, own, network) in [("/apps/other/buy", 60, 600), (CLAIM, 30, 300)] {
            for host in 1..=6 {
                let address = format!("203.0.113.{host}");
                assert_eq!(let_through(&router, path, &address, 1_000).await, own);
            }
            let mut whole = 0;
            for part in 0..50 {
                let address = format!("2001:db8:1:{part:x}::1");
                whole += let_through(&router, path, &address, 1_000).await;
            }
            assert_eq!(whole, network, "{path}");
            let buyer = let_through(&router, path, "198.51.100.1", 3).await;
            assert_eq!(buyer, 3, "{path} is still there for a buyer");
        }
        // The two pages of one purchase count together, other routes not at all.
        assert_eq!(
            let_through(&router, "/apps/other/thanks", "203.0.113.1", 5).await,
            0
        );
        assert_eq!(
            let_through(&router, "/healthz", "203.0.113.1", 500).await,
            500
        );
    }

    #[tokio::test]
    async fn without_the_header_visitors_do_not_share_one_visitors_limit() {
        let router = Router::new()
            .route("/apps/{app}/buy", get(|| async { "ok" }))
            .layer(from_fn_with_state(limits(None), rate_limit::enforce));
        assert_eq!(
            let_through(&router, "/apps/other/buy", "203.0.113.1", 200).await,
            200
        );
    }

    #[tokio::test]
    async fn a_paid_key_activates_over_http_and_a_stranger_is_refused() {
        let (router, apps) = server().await;
        let health = router
            .clone()
            .oneshot(
                axum::http::Request::get("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);

        let request =
            serde_json::json!({"key": "TALLY-AAAAA", "machine": "m1", "machine_name": "PC"});
        let (status, body) = post(
            &router,
            "/api/v1/apps/tally/licenses/activate",
            request.clone(),
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::NOT_FOUND, Some("unknown_key"))
        );

        let tally = &apps["tally"];
        tally
            .service
            .store()
            .record(
                "TALLY-AAAAA",
                PurchaseRecord {
                    provider: Provider::Stripe,
                    product: ProductKey::new("tally_full"),
                    id: "pi_1".into(),
                    aliases: Vec::new(),
                    status: EntitlementStatus::Active,
                    expires_at_unix: None,
                    event_created: 1,
                },
            )
            .await
            .unwrap();
        let (status, body) = post(&router, "/api/v1/apps/tally/licenses/activate", request).await;
        assert_eq!(status, StatusCode::OK);
        let license = body["license"].as_str().unwrap();
        LicenseClaims::verify(license, tally.signer.public_key(), "tally", "m1").unwrap();

        let (_, body) = post(
            &router,
            "/api/v1/apps/tally/licenses/check",
            serde_json::json!({"key": "tally-aaaaa", "machine": "m1"}),
        )
        .await;
        assert_eq!(body["status"], "active");
        let (status, _) = post(
            &router,
            "/api/v1/apps/nope/licenses/check",
            serde_json::json!({"key": "x", "machine": "m1"}),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn an_unsigned_webhook_is_refused() {
        let (router, _) = server().await;
        let response = router
            .oneshot(
                axum::http::Request::post("/api/v1/apps/tally/stripe_webhooks")
                    .header("stripe-signature", "t=1,v1=00")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    /// Settings like the README's, for stores of an app `tally`.
    fn store_settings() -> BTreeMap<String, String> {
        use crate::server::jwt::testing::{EC_KEY_PEM, RSA_KEY_PEM};

        [
            ("APP_STORE_ISSUER_ID", "issuer"),
            ("APP_STORE_KEY_ID", "key"),
            ("APP_STORE_PRIVATE_KEY", &EC_KEY_PEM.replace('\n', "\\n")),
            ("GOOGLE_PLAY_SERVICE_ACCOUNT_EMAIL", "verifier@example.com"),
            ("GOOGLE_PLAY_PRIVATE_KEY", RSA_KEY_PEM),
            ("TALLY_APP_STORE_PRODUCT_ID", STORE_PRODUCT),
            ("TALLY_APP_STORE_BUNDLE_ID", BUNDLE),
            ("TALLY_GOOGLE_PLAY_PRODUCT_ID", STORE_PRODUCT),
            ("TALLY_GOOGLE_PLAY_PACKAGE_NAME", "com.example.game"),
            ("TALLY_GOOGLE_PLAY_NOTIFICATION_SECRET", "our-secret"),
        ]
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .into()
    }

    const STORE_PRODUCT: &str = "com.example.tally.full";
    const BUNDLE: &str = "com.example.tally";

    fn stores(settings: &BTreeMap<String, String>) -> Result<BTreeMap<String, AppStores>, String> {
        config().stores(|name| settings.get(name).cloned())
    }

    #[test]
    fn store_settings_are_all_there_or_all_absent() {
        let full = store_settings();
        let found = stores(&full).unwrap();
        let tally = &found["tally"];
        let app_store = tally.app_store.as_ref().unwrap();
        assert_eq!(app_store.config.bundle_id, BUNDLE);
        assert_eq!(app_store.config.app_apple_id, None);
        let play = tally.play.as_ref().unwrap();
        assert_eq!(play.product_id, STORE_PRODUCT);

        // None at all, or the account's own without an app that uses them.
        assert!(stores(&BTreeMap::new()).unwrap().is_empty());
        let mut unused = full.clone();
        unused.retain(|name, _| !name.starts_with("TALLY_"));
        assert!(stores(&unused).unwrap().is_empty());
        // One store without the other.
        let mut google_only = full.clone();
        google_only.retain(|name, _| !name.contains("APP_STORE"));
        assert!(stores(&google_only).unwrap()["tally"].app_store.is_none());

        // Any one that is missing is named.
        for name in full.keys() {
            let mut partial = full.clone();
            partial.remove(name);
            assert_eq!(stores(&partial).unwrap_err(), format!("not set: {name}"));
        }
        let mut lone = full.clone();
        lone.retain(|name, _| !name.starts_with("TALLY_APP_STORE"));
        lone.insert("TALLY_APP_STORE_APP_APPLE_ID".into(), "123".into());
        assert_eq!(
            stores(&lone).unwrap_err(),
            "not set: TALLY_APP_STORE_BUNDLE_ID, TALLY_APP_STORE_PRODUCT_ID"
        );

        for (name, value, error) in [
            ("TALLY_APP_STORE_APP_APPLE_ID", "id123", "must be a number"),
            ("APP_STORE_PRIVATE_KEY", "nonsense", "not a P-256"),
            ("GOOGLE_PLAY_PRIVATE_KEY", "nonsense", "not an RSA"),
        ] {
            let mut wrong = full.clone();
            wrong.insert(name.into(), value.into());
            let said = stores(&wrong).unwrap_err();
            assert!(said.starts_with(name) && said.contains(error), "{said}");
            assert!(!said.contains("nonsense"));
        }
    }

    /// Plays Apple's transaction lookup: answers about any transaction with
    /// what it is told to, signed by the test chain.
    async fn apple(says: Arc<std::sync::Mutex<serde_json::Value>>) -> String {
        let answer = move || {
            let signed = crate::apple_jws::testing::sign(&*says.lock().unwrap());
            async move { axum::Json(serde_json::json!({ "signedTransactionInfo": signed })) }
        };
        let router = Router::new().route("/inApps/v1/transactions/{id}", get(answer));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await });
        origin
    }

    /// The server on a real (in-memory) database, selling Tally in both
    /// stores, against a pretend Apple and Google.
    async fn in_both_stores(apple: &str, google: &Google) -> Router {
        let db = surrealdb::engine::any::connect("mem://").await.unwrap();
        db.use_ns("test").use_db("test").await.unwrap();
        SurrealStore::apply_schema(&db).await.unwrap();
        let listings = stores(&store_settings()).unwrap();
        let mut server = Server::with_stores(&config(), &listings, db).unwrap();
        let mut app = Arc::into_inner(server.apps)
            .unwrap()
            .remove("tally")
            .unwrap();
        let listing = listings["tally"].app_store.clone().unwrap();
        app.service = app
            .service
            .with_app_store(AppStoreClient::against(listing.config, apple))
            .with_play(google.client());
        server.apps = Arc::new([("tally".to_string(), app)].into());
        server.router()
    }

    fn transaction() -> serde_json::Value {
        serde_json::json!({
            "transactionId": "2000000000001", "originalTransactionId": "2000000000001",
            "bundleId": BUNDLE, "productId": STORE_PRODUCT, "environment": "Production",
        })
    }

    fn claimed(token: &str) -> serde_json::Value {
        serde_json::json!({
            "store": "app_store", "product_id": STORE_PRODUCT,
            "token": token, "transaction_id": "2000000000001",
        })
    }

    const CLAIM: &str = "/api/v1/apps/tally/licenses/claim";
    const ACTIVATE: &str = "/api/v1/apps/tally/licenses/activate";

    #[tokio::test]
    async fn an_app_store_purchase_gets_its_key_over_http_until_it_is_refunded() {
        use crate::apple_jws::testing::sign;

        let says = Arc::new(std::sync::Mutex::new(transaction()));
        let google = Google::start().await;
        let router = in_both_stores(&apple(says.clone()).await, &google).await;
        let request = claimed(&sign(&transaction()));

        // Two at once, on the real store.
        let (first, second) = tokio::join!(
            post(&router, CLAIM, request.clone()),
            post(&router, CLAIM, request.clone())
        );
        assert_eq!((first.0, second.0), (StatusCode::OK, StatusCode::OK));
        assert_eq!(first.1, second.1);
        let key = first.1["key"].as_str().unwrap().to_string();
        assert!(key.starts_with("TALLY-"));
        let laptop = serde_json::json!({ "key": key, "machine": "laptop" });
        let (status, _) = post(&router, ACTIVATE, laptop.clone()).await;
        assert_eq!(status, StatusCode::OK);

        // Another app's purchase, another product, and a forgery.
        let mut foreign = transaction();
        foreign["bundleId"] = "com.example.other".into();
        for token in [sign(&foreign), "e30.e30.e30".into()] {
            let (status, body) = post(&router, CLAIM, claimed(&token)).await;
            assert_eq!(
                (status, body["error"].as_str()),
                (StatusCode::BAD_REQUEST, Some("invalid_purchase"))
            );
        }
        let mut other = request.clone();
        other["product_id"] = "com.example.tally.tip".into();
        let (status, body) = post(&router, CLAIM, other).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("wrong_product"))
        );

        // Refunded: Apple says so, and the notification revokes the key.
        says.lock().unwrap()["revocationDate"] = 1_800_000_000_000_i64.into();
        let notification = serde_json::json!({ "signedPayload": sign(&serde_json::json!({
            "notificationType": "REFUND",
            "data": {
                "bundleId": BUNDLE, "environment": "Production",
                "signedTransactionInfo": sign(&transaction()),
            },
        })) });
        let address = "/api/v1/apps/tally/app_store_notifications";
        let (status, _) = post(&router, address, notification).await;
        assert_eq!(status, StatusCode::OK);
        let (status, body) = post(&router, ACTIVATE, laptop).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::FORBIDDEN, Some("revoked"))
        );
        let (status, body) = post(&router, CLAIM, request).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::FORBIDDEN, Some("revoked"))
        );
    }

    #[tokio::test]
    async fn a_google_play_refund_revokes_the_key_over_http() {
        let google = Google::start().await;
        let router = in_both_stores("http://127.0.0.1:9", &google).await;
        let says = |state: i32| {
            *google.says.lock().unwrap() = (
                200,
                serde_json::json!({ "purchaseState": state, "orderId": "GPA.1" }),
            );
        };
        says(0);
        let request = serde_json::json!({
            "store": "play_store", "product_id": STORE_PRODUCT,
            "token": "one", "transaction_id": "one",
        });
        let (status, body) = post(&router, CLAIM, request).await;
        assert_eq!(status, StatusCode::OK);
        let laptop = serde_json::json!({ "key": body["key"], "machine": "laptop" });
        let (status, _) = post(&router, ACTIVATE, laptop.clone()).await;
        assert_eq!(status, StatusCode::OK);

        says(1);
        let voided = push(serde_json::json!({
            "packageName": "com.example.game",
            "voidedPurchaseNotification": { "purchaseToken": "one", "productType": 2, "refundType": 1 }
        }));
        let voided: serde_json::Value = serde_json::from_slice(&voided).unwrap();
        let address =
            |secret: &str| format!("/api/v1/apps/tally/play_notifications?token={secret}");
        let (status, _) = post(&router, &address("a-guess"), voided.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = post(&router, &address("our-secret"), voided).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = post(&router, ACTIVATE, laptop).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn an_app_without_store_settings_says_it_is_not_sold_there() {
        let (router, _) = server().await;
        let (status, body) = post(&router, CLAIM, claimed("x")).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::NOT_FOUND, Some("not_sold_here"))
        );
        for address in ["app_store_notifications", "play_notifications?token=x"] {
            let address = format!("/api/v1/apps/tally/{address}");
            let (status, _) = post(&router, &address, serde_json::json!({})).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
        }
    }
}
