from typing import Any, Dict, List, Union

from webauthn.authentication.verify_authentication_response import (
    VerifiedAuthentication,
    verify_authentication_response,
)
from webauthn.helpers import parse_authentication_credential_json
from webauthn.helpers.exceptions import (
    AuthenticationLocked,
    InvalidAuthenticationResponse,
)
from webauthn.helpers.structs import AuthenticationCredential

from .manager import FallbackManager


def verify_authentication_response_with_fallback(
    *,
    fallback_manager: FallbackManager,
    credential: Union[str, Dict[str, Any], AuthenticationCredential],
    expected_challenge: bytes,
    expected_rp_id: str,
    expected_origin: Union[str, List[str]],
    credential_public_key: bytes,
    credential_current_sign_count: int,
    require_user_verification: bool = False,
) -> VerifiedAuthentication:
    """
    Drop-in compatible wrapper around `verify_authentication_response` that
    additionally drives the fallback state machine: consecutive failures are
    recorded (eventually triggering cooldown, backup-factor, and locked
    stages), and a success recovers the credential.

    Accepts the exact same arguments as `verify_authentication_response` plus
    a `fallback_manager`, and returns the same `VerifiedAuthentication`.

    Raises:
        `helpers.exceptions.AuthenticationLocked` if the credential is in
        cooldown or locked and the attempt is not allowed.
        `helpers.exceptions.InvalidAuthenticationResponse` if the response
        cannot be verified (the failure is recorded before re-raising).
    """
    if isinstance(credential, str) or isinstance(credential, dict):
        parsed_credential = parse_authentication_credential_json(credential)
    else:
        parsed_credential = credential
    credential_id = parsed_credential.raw_id

    if not fallback_manager.is_attempt_allowed(credential_id):
        record = fallback_manager.get_record(credential_id)
        raise AuthenticationLocked(
            f"Credential is in fallback stage {record.stage.name}; attempt rejected"
        )

    try:
        verification = verify_authentication_response(
            credential=parsed_credential,
            expected_challenge=expected_challenge,
            expected_rp_id=expected_rp_id,
            expected_origin=expected_origin,
            credential_public_key=credential_public_key,
            credential_current_sign_count=credential_current_sign_count,
            require_user_verification=require_user_verification,
        )
    except InvalidAuthenticationResponse:
        fallback_manager.record_failure(credential_id)
        raise

    fallback_manager.record_success(credential_id)
    return verification
