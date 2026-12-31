# g3-payments

Purchases, subscriptions, trials and license keys for apps. Every way of
paying (Stripe, the App Store, Google Play, a signed license file) ends in the
same entitlement snapshot, so app code asks one question: does this user own
this product? G3 apps use it, and nothing in it is specific to them.

**Status: early.** The shared types, Apple signed-data checks, Stripe, license
keys with trials, the SurrealDB store, the App Store and Google Play checks,
license keys for store purchases and the standalone server work. Buying through
`native` has not met a real App Store or Google Play account yet.

```rust
use g3_payments::{
    EntitlementSnapshot,
    catalog::{Catalog, CatalogProduct, PurchaseKind},
};

let catalog = Catalog::new(vec![
    CatalogProduct::new("full_game", PurchaseKind::OneTime)
        .stripe_price(std::env::var("STRIPE_PRICE_FULL_GAME")?)
        .store_id("com.example.game.full_game"),
])?;

let snapshot: EntitlementSnapshot = /* verified by the server */;
if snapshot.owns("full_game") { /* unlock */ }
```

Use `owns_at(product, now)` wherever a subscription can be involved: `owns`
ignores expiry.

## Features

| Feature | Side | What it adds |
| --- | --- | --- |
| (none) | everywhere | `entitlements` and `catalog`: the shared types |
| `apple-jws` | client and server | Checks Apple's signed data to Apple Root CA - G3 |
| `native` | iOS, Android | Sells a license through StoreKit and Play Billing (g3-native-plugins) and gets its key |
| `license` | desktop, mobile | Trial clock, offline license check, activation |
| `server` | server | `PaymentsService`, the `Store` trait, webhook and license routes |
| `stripe` | server | Checkout, subscriptions, billing portal, webhooks |
| `app-store` | server | App Store Server API and Notifications V2 |
| `play` | server | Google Play Developer API: one-time purchases, subscriptions and real-time developer notifications |
| `license-server` | server | Issuing, activating and signing licenses |
| `surreal` | server | The `Store` trait on SurrealDB |
| `standalone` | server | The `g3-payments-server` binary, below |

Turn on client features in the app's client build and server features in its
`server` feature only, so no server dependency reaches a browser or phone
build.

## Using it

```toml
[dependencies]
g3-payments = { version = "0.4", features = ["native"] }
```

## The standalone server

`g3-payments-server` sells one-time license keys through Stripe Checkout for
apps that have no server of their own, and activates and re-checks them. It
also gives a key for a purchase made in the App Store or Google Play. One
server can sell several apps. It needs SurrealDB 3 and a Stripe account.

```bash
docker pull ghcr.io/g3techhq/g3-payments-server:latest
# or build it from a clean checkout:
git archive HEAD | docker build -t g3-payments-server -
```

The image listens on port 8080 and runs as an unprivileged user.

### Settings

| Variable | |
| --- | --- |
| `PUBLIC_URL` | The server's public origin, such as `https://pay.example.com`. Checkout returns here. |
| `PORT` | Default `8080`. |
| `CLIENT_IP_HEADER` | The header your proxy writes the visitor's address in, such as `CF-Connecting-IP`. Set it only when nobody can reach the server past that proxy. Without it, only the limits for everybody together hold, and one visitor can use those up. |
| `STRIPE_SECRET_KEY` | A secret key, or a restricted key with Checkout Sessions read and write. |
| `G3_PAYMENTS_APPS` | The app ids it sells, comma separated: lower-case letters, digits and `-`. |
| `SURREALDB_HOST` | Default `ws://127.0.0.1:8000`. |
| `SURREALDB_NAMESPACE`, `SURREALDB_NAME` | Default `g3-payments` and `production`. |
| `SURREALDB_USER`, `SURREALDB_PASSWORD` | Optional sign-in. |
| `SURREALDB_AUTH_LEVEL` | `root` (default), `namespace` or `database`. |

Per app, with its id upper-cased and `-` made `_` (`my-app` → `MY_APP`):

| Variable | |
| --- | --- |
| `<APP>_STRIPE_PRICE` | A one-time Stripe price (`price_...`). |
| `<APP>_STRIPE_WEBHOOK_SECRET` | The signing secret (`whsec_...`) of the app's webhook endpoint. |
| `<APP>_LICENSE_SIGNING_KEY` | The seed from `gen-key`. |
| `<APP>_NAME` | Shown on the buy pages. Default: the id. |
| `<APP>_PRODUCT` | The product key licenses grant. Default `<id>_full`. |
| `<APP>_MACHINE_LIMIT` | Devices one key may activate. Default `3`. |

Every setting that is missing is named at once, and the server will not start
without them.

An app sold in the App Store or Google Play as well has more, described under
[Store purchases](#store-purchases). Leave them all out for one that is not.

### Setting up an app

1. `g3-payments-server gen-key` prints a signing seed for the server and the
   public key the app checks licenses with. Keep the seed secret and backed
   up: a new one strands every license issued under the old one.
2. In Stripe, make a product with one one-time price, and a webhook endpoint
   at `<PUBLIC_URL>/api/v1/apps/<app>/stripe_webhooks` for
   `checkout.session.completed`, `checkout.session.async_payment_succeeded`
   and `charge.refunded`.
   In Stripe's settings, turn on the email to customers about successful
   payments: that receipt carries the license key, for a buyer who closes the
   thanks page too early.
3. Set the app's variables and start the server. It loads its schema at
   start; `g3-payments-server migrate start` does that on its own, for a
   migration job with more database rights than the server.
4. In the app, with the `license` feature: `LicenseClient::new(PUBLIC_URL, app)`
   activates and re-checks keys (`buy_url()` is the page that starts
   Checkout), and `LicenseState::access(app, public_key, now)` runs the trial
   and verifies the stored license file offline against the public key from
   step 1.

### Routes

| Route | |
| --- | --- |
| `GET /` | The apps on sale |
| `GET /apps/<app>/buy` | Starts Checkout |
| `GET /apps/<app>/thanks`, `/cancelled` | Checkout's return pages; thanks shows the key |
| `POST /api/v1/apps/<app>/stripe_webhooks` | Stripe events; unsigned requests get 400 |
| `POST /api/v1/apps/<app>/app_store_notifications` | App Store Server Notifications V2 |
| `POST /api/v1/apps/<app>/play_notifications?token=<secret>` | Google Play's real-time developer notifications |
| `POST /api/v1/apps/<app>/licenses/{activate,check,deactivate,claim}` | Used by `LicenseClient` |
| `GET /healthz`, `/api/v1/health/ready` | Liveness, and readiness including the database |

## Store purchases

Somebody who buys the app's one-time product in the App Store or Google Play
gets a license key too, and can enter it on their other devices. The server asks
Apple or Google about the purchase and answers with its key. The same purchase
always gives the same key, a refund revokes it, and `<APP>_MACHINE_LIMIT` counts
the phone like any other device.

### In the app

With the `native` feature, on iOS and in the Google Play build:

```rust
use g3_payments::{license::LicenseClient, native::{LicenseShop, Outcome}};

static SHOP: LazyLock<LicenseShop> =
    LazyLock::new(|| LicenseShop::new(LicenseClient::new(PUBLIC_URL, "my-app"), PRODUCT_ID));

// Saves the key and activates it for this phone. The purchase is finished
// with the store only after an `Ok`.
async fn keep(key: String) -> Result<(), String> { /* ... */ }

// Once, at launch: purchases that are paid or approved later.
spawn(SHOP.listen(keep, |result| show(result)));

let price = SHOP.product().await?.map(|product| product.display_price);
match SHOP.buy(keep).await? {           // or SHOP.restore(keep)
    Outcome::Licensed { key } => { /* show the key, for other devices */ }
    Outcome::Pending => { /* not paid yet; `listen` brings the key */ }
    Outcome::Nothing => { /* the sheet was closed */ }
}
```

A step that fails leaves the purchase unfinished, and it is tried again. Google
Play refunds a purchase that stays unfinished for three days.

Apple does not let an iPhone app unlock itself with a key bought elsewhere
(guideline 3.1.1), so leave the key field out of the App Store build.

### On the server

Once, for the whole developer account:

| Variable | |
| --- | --- |
| `APP_STORE_ISSUER_ID`, `APP_STORE_KEY_ID`, `APP_STORE_PRIVATE_KEY` | The In-App Purchase key below. Write the `.p8` file on one line with `\n` for each line break. |
| `GOOGLE_PLAY_SERVICE_ACCOUNT_EMAIL`, `GOOGLE_PLAY_PRIVATE_KEY` | The service account below. |

Per app. Set all of a store's, or none:

| Variable | |
| --- | --- |
| `<APP>_APP_STORE_PRODUCT_ID` | The product id in App Store Connect. |
| `<APP>_APP_STORE_BUNDLE_ID` | The app's bundle id. |
| `<APP>_APP_STORE_APP_APPLE_ID` | Its Apple ID, a number. Optional; when set, a notification must name it. |
| `<APP>_GOOGLE_PLAY_PRODUCT_ID` | The product id in Play Console. |
| `<APP>_GOOGLE_PLAY_PACKAGE_NAME` | The app's package name. |
| `<APP>_GOOGLE_PLAY_NOTIFICATION_SECRET` | A long random text of your own. |

The server does not start with only some of them, or with a private key it
cannot use.

In **App Store Connect**:

1. In the app, add a *non-consumable* in-app purchase. Leave Family Sharing off,
   unless each family member should get a key of their own.
2. Under Users and Access, Integrations, In-App Purchase, make a key. It shows
   the issuer id and key id, and gives the `.p8` file once.
3. In the app's App Information, set the App Store Server Notifications address,
   Version 2, for production and sandbox, to
   `<PUBLIC_URL>/api/v1/apps/<app>/app_store_notifications`. Refunds revoke
   nothing without it.

In **Play Console** and Google Cloud:

1. In the app, add a one-time product and activate it.
2. In Google Cloud, turn on the Google Play Android Developer API and make a
   service account with a JSON key. Invite its address in Play Console with
   access to the app's financial data and orders.
3. In Google Cloud, make a Pub/Sub topic that
   `google-play-developer-notifications@system.gserviceaccount.com` may publish
   to, with a push subscription to
   `<PUBLIC_URL>/api/v1/apps/<app>/play_notifications?token=<the secret>`. Name
   the topic in Play Console under Monetization setup, and choose voided
   purchases and one-time products as well as subscriptions.

A purchase in Apple's sandbox or TestFlight, or by a Google Play license tester,
costs nothing and gets a working key too, because App Review buys that way.

### Why a claim gets no key

| Code | Status | |
| --- | --- | --- |
| `not_sold_here` | 404 | The server has no settings for this app in that store. |
| `wrong_product` | 400 | A purchase of something else. |
| `invalid_purchase` | 400 | The store knows no such purchase for this app. |
| `not_paid` | 409 | Pending. Ask again once it is paid. |
| `revoked` | 403 | Refunded. |
| `unavailable` | 503 | The store or the database failed. Try again. |

## License

MIT or Apache-2.0, at your option.
