//! Activation, re-check and deactivation against `g3-payments-server`.
//!
//! Every route is under `{base}/api/v1/apps/{app}/licenses/`, and takes and
//! answers JSON (the [`wire`] types, shared with the server):
//!
//! | Route | Answer |
//! | --- | --- |
//! | `POST activate` `{key, machine, machine_name}` | 200 `{license}`, or an error code |
//! | `POST check` `{key, machine}` | 200 `{status: "active" \| "revoked"}` |
//! | `POST deactivate` `{key, machine}` | 200 `{}` |
//! | `POST claim` `{store, product_id, token, transaction_id}` | 200 `{key}`, or an error code |
//!
//! `claim` turns a purchase made in the App Store or Google Play into a key,
//! the same one each time it is asked.
//!
//! The buy page is `{base}/apps/{app}/buy`; Checkout returns the buyer to a
//! page that shows the key.

use super::file::normalize_key;
use crate::entitlements::Provider;

/// The JSON the license routes take and answer.
pub mod wire {
    use serde::{Deserialize, Serialize};

    use crate::entitlements::Provider;

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct ActivateRequest {
        pub key: String,
        pub machine: String,
        /// A name the buyer recognises, such as the computer's host name,
        /// shown when they manage their activations.
        #[serde(default)]
        pub machine_name: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct ActivateResponse {
        pub license: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct MachineRequest {
        pub key: String,
        pub machine: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct CheckResponse {
        /// `active` or `revoked`.
        pub status: String,
    }

    /// A purchase made in an app store, to be given a key for.
    #[derive(Clone, Serialize, Deserialize)]
    pub struct ClaimRequest {
        /// `app_store` or `play_store`.
        pub store: Provider,
        /// The product's id in that store.
        pub product_id: String,
        /// The App Store's signed transaction, or Google Play's purchase token.
        pub token: String,
        /// The App Store's transaction id, or the purchase token again.
        pub transaction_id: String,
    }

    impl std::fmt::Debug for ClaimRequest {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("ClaimRequest")
                .field("store", &self.store)
                .field("product_id", &self.product_id)
                .finish_non_exhaustive()
        }
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct ClaimResponse {
        pub key: String,
    }

    /// An error answer. `limit` comes with `machine_limit`.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct ErrorResponse {
        pub error: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub limit: Option<u32>,
    }

    pub const UNKNOWN_KEY: &str = "unknown_key";
    pub const NOT_PAID: &str = "not_paid";
    pub const REVOKED: &str = "revoked";
    pub const MACHINE_LIMIT: &str = "machine_limit";
    pub const BAD_REQUEST: &str = "bad_request";
    /// The server does not sell this app in that store.
    pub const NOT_SOLD_HERE: &str = "not_sold_here";
    /// The purchase is of another product than this app's license.
    pub const WRONG_PRODUCT: &str = "wrong_product";
    /// The store knows no such purchase for this app.
    pub const INVALID_PURCHASE: &str = "invalid_purchase";
}

/// Why activation failed, worded for the person entering the key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActivateError {
    /// No such key for this app.
    UnknownKey,
    /// The key exists but its payment has not gone through yet.
    NotPaid,
    /// The purchase was refunded.
    Revoked,
    /// The key is active on as many devices as it allows.
    MachineLimit(u32),
    /// The server answered with a license this app cannot read.
    BadLicense,
    /// The server could not be reached or failed. Worth trying again.
    Unavailable(String),
}

impl std::fmt::Display for ActivateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownKey => f.write_str("That license key isn't one we know. Check it and try again."),
            Self::NotPaid => f.write_str("That purchase hasn't gone through yet. Try again in a minute."),
            Self::Revoked => f.write_str("That license was refunded and no longer works."),
            Self::MachineLimit(1) => f.write_str(
                "That key is already in use on another device. Deactivate it there first.",
            ),
            Self::MachineLimit(limit) => write!(
                f,
                "That key is already in use on {limit} devices. Deactivate one of them first."
            ),
            Self::BadLicense => f.write_str("The license server sent something this version can't read. Update the app and try again."),
            Self::Unavailable(_) => f.write_str("Couldn't reach the license server. Check your connection and try again."),
        }
    }
}

impl std::error::Error for ActivateError {}

/// Why a store purchase got no key, worded for the person who bought it. A
/// purchase that got none is still theirs: keep it unfinished with the store
/// and ask again later.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimError {
    /// The server does not sell this app in this store.
    NotSoldHere,
    /// The purchase is not this app's license.
    WrongProduct,
    /// The store does not confirm the purchase.
    Invalid,
    /// It is not paid yet.
    Pending,
    /// The purchase was refunded.
    Revoked,
    /// The server or the store could not be reached or failed. Worth trying
    /// again.
    Unavailable(String),
}

impl std::fmt::Display for ClaimError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotSoldHere => "This version can't turn a store purchase into a license yet. Update the app and try again.",
            Self::WrongProduct => "That purchase isn't a license for this app.",
            Self::Invalid => "The store didn't confirm that purchase. Try again in a minute.",
            Self::Pending => "That purchase hasn't gone through yet. Your license comes once it has.",
            Self::Revoked => "That purchase was refunded and no longer gives a license.",
            Self::Unavailable(_) => "Couldn't reach the license server. Your purchase is safe. Check your connection and try again.",
        })
    }
}

impl std::error::Error for ClaimError {}

/// A re-check's answer. Only `Revoked` locks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckOutcome {
    Active,
    Revoked,
    /// No answer, or one this version cannot read. Changes nothing.
    Unreachable,
}

/// Talks to the license server for one app.
#[derive(Clone, Debug)]
pub struct LicenseClient {
    base: String,
    app: String,
}

impl LicenseClient {
    /// `base` is the server's origin, such as `https://pay.g3tech.net`;
    /// `app` this app's id there.
    pub fn new(base: impl Into<String>, app: impl Into<String>) -> Self {
        Self {
            base: base.into().trim_end_matches('/').to_string(),
            app: app.into(),
        }
    }

    pub fn app(&self) -> &str {
        &self.app
    }

    /// The page to send a buyer to, in their browser.
    pub fn buy_url(&self) -> String {
        format!("{}/apps/{}/buy", self.base, self.app)
    }

    fn route(&self, name: &str) -> String {
        format!("{}/api/v1/apps/{}/licenses/{name}", self.base, self.app)
    }

    /// Activates `key` on `machine`, returning the signed license file.
    pub async fn activate(
        &self,
        key: &str,
        machine: &str,
        machine_name: &str,
    ) -> Result<String, ActivateError> {
        let request = wire::ActivateRequest {
            key: normalize_key(key),
            machine: machine.into(),
            machine_name: machine_name.into(),
        };
        let response = http()?
            .post(self.route("activate"))
            .json(&request)
            .send()
            .await
            .map_err(|error| ActivateError::Unavailable(error.without_url().to_string()))?;
        let status = response.status();
        let body = response
            .bytes()
            .await
            .map_err(|error| ActivateError::Unavailable(error.without_url().to_string()))?;
        if status.is_success() {
            return serde_json::from_slice::<wire::ActivateResponse>(&body)
                .map(|answer| answer.license)
                .map_err(|_| ActivateError::BadLicense);
        }
        Err(match serde_json::from_slice::<wire::ErrorResponse>(&body) {
            Ok(answer) => match answer.error.as_str() {
                wire::UNKNOWN_KEY => ActivateError::UnknownKey,
                wire::NOT_PAID => ActivateError::NotPaid,
                wire::REVOKED => ActivateError::Revoked,
                wire::MACHINE_LIMIT => ActivateError::MachineLimit(answer.limit.unwrap_or(0)),
                other => ActivateError::Unavailable(other.to_string()),
            },
            Err(_) => ActivateError::Unavailable(format!("license server answered {status}")),
        })
    }

    /// The license key for a purchase made in `store` (the App Store or
    /// Google Play). The same purchase gives the same key each time, on this
    /// phone or another. `product_id`, `token` and `transaction_id` are
    /// g3-native-plugins' `Entitlement` fields `product_id`, `purchase_token`
    /// and `transaction_id`.
    ///
    /// Save the key before finishing the purchase with the store: the
    /// `native` feature's `LicenseShop` does both in that order.
    pub async fn claim(
        &self,
        store: Provider,
        product_id: &str,
        token: &str,
        transaction_id: &str,
    ) -> Result<String, ClaimError> {
        let request = wire::ClaimRequest {
            store,
            product_id: product_id.into(),
            token: token.into(),
            transaction_id: transaction_id.into(),
        };
        let unreachable =
            |error: reqwest::Error| ClaimError::Unavailable(error.without_url().to_string());
        let client = http().map_err(|error| ClaimError::Unavailable(error.to_string()))?;
        let response = client
            .post(self.route("claim"))
            .json(&request)
            .send()
            .await
            .map_err(unreachable)?;
        let status = response.status();
        let body = response.bytes().await.map_err(unreachable)?;
        if status.is_success() {
            return match serde_json::from_slice::<wire::ClaimResponse>(&body) {
                Ok(answer) if !answer.key.is_empty() => Ok(answer.key),
                _ => Err(ClaimError::Unavailable(
                    "the license server sent no key".into(),
                )),
            };
        }
        Err(match serde_json::from_slice::<wire::ErrorResponse>(&body) {
            Ok(answer) => match answer.error.as_str() {
                wire::NOT_SOLD_HERE => ClaimError::NotSoldHere,
                wire::WRONG_PRODUCT => ClaimError::WrongProduct,
                wire::INVALID_PURCHASE => ClaimError::Invalid,
                wire::NOT_PAID => ClaimError::Pending,
                wire::REVOKED => ClaimError::Revoked,
                other => ClaimError::Unavailable(other.to_string()),
            },
            Err(_) => ClaimError::Unavailable(format!("license server answered {status}")),
        })
    }

    /// Asks whether the license on `machine` still stands.
    pub async fn check(&self, key: &str, machine: &str) -> CheckOutcome {
        let request = wire::MachineRequest {
            key: normalize_key(key),
            machine: machine.into(),
        };
        let Ok(client) = http() else {
            return CheckOutcome::Unreachable;
        };
        let Ok(response) = client.post(self.route("check")).json(&request).send().await else {
            return CheckOutcome::Unreachable;
        };
        if !response.status().is_success() {
            return CheckOutcome::Unreachable;
        }
        match response.json::<wire::CheckResponse>().await {
            Ok(answer) if answer.status == "active" => CheckOutcome::Active,
            Ok(answer) if answer.status == "revoked" => CheckOutcome::Revoked,
            _ => CheckOutcome::Unreachable,
        }
    }

    /// Frees this machine's activation, so the key can move to another.
    pub async fn deactivate(&self, key: &str, machine: &str) -> Result<(), ActivateError> {
        let request = wire::MachineRequest {
            key: normalize_key(key),
            machine: machine.into(),
        };
        let response = http()?
            .post(self.route("deactivate"))
            .json(&request)
            .send()
            .await
            .map_err(|error| ActivateError::Unavailable(error.without_url().to_string()))?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(ActivateError::Unavailable(format!(
                "license server answered {}",
                response.status()
            )))
        }
    }
}

/// The HTTP client for license requests. On Android it trusts the bundled
/// Mozilla roots: reqwest's default verifier there needs JNI setup and a
/// Kotlin component the apps do not ship, and would panic on the first HTTPS
/// handshake. Other platforms keep the system's trust store.
fn http() -> Result<reqwest::Client, ActivateError> {
    #[cfg(not(target_arch = "wasm32"))]
    #[allow(
        deprecated,
        reason = "rustls 0.23.48 deprecates it: ring has no post-quantum key exchange, but it is the one crypto backend that also builds for the browser and phones."
    )]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let builder = reqwest::Client::builder();
    #[cfg(not(target_arch = "wasm32"))]
    let builder = builder.timeout(std::time::Duration::from_secs(15));
    #[cfg(target_os = "android")]
    let builder = builder.tls_certs_only(
        webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .iter()
            .filter_map(|cert| reqwest::Certificate::from_der(cert).ok()),
    );
    builder
        .build()
        .map_err(|error| ActivateError::Unavailable(error.without_url().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_key_says_so_for_one_device_and_for_several() {
        assert_eq!(
            ActivateError::MachineLimit(1).to_string(),
            "That key is already in use on another device. Deactivate it there first."
        );
        assert_eq!(
            ActivateError::MachineLimit(3).to_string(),
            "That key is already in use on 3 devices. Deactivate one of them first."
        );
    }

    #[test]
    fn routes_and_the_buy_page_sit_under_the_app() {
        let client = LicenseClient::new("https://pay.example.com/", "tally");
        assert_eq!(client.buy_url(), "https://pay.example.com/apps/tally/buy");
        assert_eq!(
            client.route("activate"),
            "https://pay.example.com/api/v1/apps/tally/licenses/activate"
        );
    }

    #[tokio::test]
    async fn an_unreachable_server_never_reads_as_revoked() {
        let client = LicenseClient::new("http://127.0.0.1:9", "tally");
        assert_eq!(
            client.check("TALLY-AAAA", "m1").await,
            CheckOutcome::Unreachable
        );
        assert!(matches!(
            client.activate("TALLY-AAAA", "m1", "pc").await,
            Err(ActivateError::Unavailable(_))
        ));
        assert!(matches!(
            client
                .claim(Provider::PlayStore, "full", "token", "token")
                .await,
            Err(ClaimError::Unavailable(_))
        ));
    }

    #[test]
    fn a_claim_never_prints_its_proof() {
        let request = wire::ClaimRequest {
            store: Provider::PlayStore,
            product_id: "full".into(),
            token: "secret-token".into(),
            transaction_id: "secret-token".into(),
        };
        assert!(!format!("{request:?}").contains("secret-token"));
        assert_eq!(
            serde_json::to_value(&request).unwrap()["store"],
            "play_store"
        );
    }
}
