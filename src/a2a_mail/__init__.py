"""a2a-mail binding 0.1.0-alpha.13 — a complete local implementation of
an A2A mail binding profile: canonical A2A v1.0 payloads (official
a2a-sdk types) carried in email, with Ed25519 signatures as access
control, recipient-bound signed blocks, optional X25519 sealed
payloads, replay protection, and a local task ledger. The profile is
identified by the BINDING_URI (a tag URI per RFC 4151: a name, not a
locator); PROFILE_VERSION carries the version separately."""
from .binding import MailAgent, BINDING_ID, BINDING_URI, PROFILE_VERSION, ComposedMail, echo_handler
from .ledger import Ledger
from . import codec, crypto, envelope

__all__ = ["MailAgent", "BINDING_ID", "BINDING_URI", "PROFILE_VERSION",
           "ComposedMail", "echo_handler", "Ledger", "codec", "crypto", "envelope"]
