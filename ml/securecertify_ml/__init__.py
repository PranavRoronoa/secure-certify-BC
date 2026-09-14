"""SecureCertify advisory fraud-analysis package.

Advisory only. Nothing in this package decides whether a certificate is
authentic, intact, valid, revoked, accessible, or anchored. Those answers come
from server/fileAccess.cjs (SHA-256), server/authorize.cjs and
server/grants.cjs (access), and server/blockchain.cjs (ledger) - and they stay
there. See ml/README.md.

The public surface is deliberately one function:

    from securecertify_ml import analyze
    result = analyze(payload)          # -> dict, never raises
"""

from .contract import SCHEMA_VERSION
from .inference import analyze

__all__ = ["analyze", "SCHEMA_VERSION"]
__version__ = "0.1.0"
