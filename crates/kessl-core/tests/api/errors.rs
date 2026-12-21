use kessl_core::api::{ErrorBody, ErrorCode};
use serde_json::json;

use crate::round_trip;

#[test]
fn an_error_body_has_the_code_and_the_message() {
    round_trip(
        ErrorBody::new(ErrorCode::Locked, "the server is locked"),
        json!({"error": "locked", "message": "the server is locked"}),
    );
}

#[test]
fn an_error_body_of_another_server_leaves_out_what_it_does_not_have() {
    let body: ErrorBody = serde_json::from_value(json!({"error": "wrong_token"})).unwrap();

    assert_eq!(body.error, "wrong_token");
    assert_eq!(body.message, "");

    let body: ErrorBody = serde_json::from_value(json!({"error": null, "message": 5})).unwrap();
    assert_eq!(body, ErrorBody::default());
    let body: ErrorBody = serde_json::from_value(json!({"error": "x", "message": [1]})).unwrap();
    assert_eq!((body.error.as_str(), body.message.as_str()), ("x", ""));

    assert!(serde_json::from_str::<ErrorBody>("no JSON").is_err());
}

#[test]
fn each_error_code_has_its_text_and_its_status() {
    let cases = [
        (ErrorCode::BadRequest, "bad_request", 400),
        (ErrorCode::InvalidId, "invalid_id", 400),
        (ErrorCode::WrongKind, "wrong_kind", 400),
        (ErrorCode::InvalidSecret, "invalid_secret", 400),
        (ErrorCode::InvalidLength, "invalid_length", 400),
        (ErrorCode::InvalidRecipe, "invalid_recipe", 400),
        (ErrorCode::PinNeeded, "pin_needed", 400),
        (ErrorCode::InvalidName, "invalid_name", 400),
        (ErrorCode::Unauthorized, "unauthorized", 401),
        (ErrorCode::WrongPin, "wrong_pin", 403),
        (ErrorCode::NotConfirmed, "not_confirmed", 403),
        (ErrorCode::WrongCode, "wrong_code", 403),
        (ErrorCode::NotFound, "not_found", 404),
        (ErrorCode::MethodNotAllowed, "method_not_allowed", 405),
        (ErrorCode::Exists, "exists", 409),
        (ErrorCode::NameTaken, "name_taken", 409),
        (ErrorCode::VaultExists, "vault_exists", 409),
        (ErrorCode::TooLarge, "too_large", 413),
        (ErrorCode::Locked, "locked", 423),
        (ErrorCode::UnlockFailed, "unlock_failed", 500),
        (ErrorCode::Internal, "internal", 500),
        (ErrorCode::NoPasskeys, "no_passkeys", 501),
        (ErrorCode::NotSetUp, "not_set_up", 503),
    ];

    for (code, text, status) in cases {
        assert_eq!((code.as_str(), code.status()), (text, status), "{code:?}");
    }
}
