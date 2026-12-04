from .registration.generate_registration_options import generate_registration_options
from .registration.verify_registration_response import verify_registration_response
from .authentication.generate_authentication_options import (
    generate_authentication_options,
)
from .authentication.verify_authentication_response import (
    verify_authentication_response,
)
from .fallback import (
    FallbackManager,
    FallbackRecord,
    FallbackStage,
    verify_authentication_response_with_fallback,
)
from .helpers import base64url_to_bytes, options_to_json

__version__ = "3.0.1"

__all__ = [
    "generate_registration_options",
    "verify_registration_response",
    "generate_authentication_options",
    "verify_authentication_response",
    "verify_authentication_response_with_fallback",
    "FallbackManager",
    "FallbackRecord",
    "FallbackStage",
    "base64url_to_bytes",
    "options_to_json",
]
