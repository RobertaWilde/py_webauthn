class WebAuthnException(Exception):
    pass


class InvalidRegistrationOptions(WebAuthnException):
    pass


class InvalidRegistrationResponse(WebAuthnException):
    pass


class InvalidAuthenticationOptions(WebAuthnException):
    pass


class InvalidAuthenticationResponse(WebAuthnException):
    pass


class InvalidPublicKeyStructure(WebAuthnException):
    pass


class UnsupportedPublicKeyType(WebAuthnException):
    pass


class InvalidJSONStructure(WebAuthnException):
    pass


class InvalidAuthenticatorDataStructure(WebAuthnException):
    pass


class SignatureVerificationException(WebAuthnException):
    pass


class UnsupportedAlgorithm(WebAuthnException):
    pass


class UnsupportedPublicKey(WebAuthnException):
    pass


class UnsupportedEC2Curve(WebAuthnException):
    pass


class InvalidTPMPubAreaStructure(WebAuthnException):
    pass


class InvalidTPMCertInfoStructure(WebAuthnException):
    pass


class InvalidCertificateChain(WebAuthnException):
    pass


class InvalidBackupFlags(WebAuthnException):
    pass


class InvalidCBORData(WebAuthnException):
    pass


class InvalidAttestationObjectStructure(WebAuthnException):
    pass


class InvalidChallenge(WebAuthnException, ValueError):
    """Base class for challenge lifecycle validation failures.

    Also subclasses :class:`ValueError` so callers that treat malformed or
    rejected challenge input as a value error can catch it uniformly.
    """


# Generic alias for code that names the base failure ``ChallengeError``.
ChallengeError = InvalidChallenge


class EmptyChallenge(InvalidChallenge):
    """A challenge was missing or empty."""


class ChallengeNotFound(InvalidChallenge):
    """No unexpired challenge record exists for the presented challenge."""


class ChallengeExpired(InvalidChallenge):
    """The challenge's expiration time has passed."""


class ChallengeAlreadyConsumed(InvalidChallenge):
    """The challenge was already consumed by a previous successful validation."""


class ChallengeSessionMismatch(InvalidChallenge):
    """The challenge is bound to a different session than the one presenting it."""


# Convenience aliases for callers that prefer the ``*Error`` naming convention.
InvalidChallengeError = InvalidChallenge
ChallengeValidationError = InvalidChallenge
EmptyChallengeError = EmptyChallenge
ChallengeNotFoundError = ChallengeNotFound
ChallengeExpiredError = ChallengeExpired
ChallengeAlreadyConsumedError = ChallengeAlreadyConsumed
ChallengeSessionMismatchError = ChallengeSessionMismatch
