"""
adns -- an authoritative DNS server, offline DNSSEC signer, and key generator.

This package is the module-split successor to the former single-file
adns_server.py. See Design.md section 10.
"""

import warnings

from cryptography.utils import CryptographyDeprecationWarning

__version__ = '0.19.0'

# cryptography 51 deprecates DSA. dnspython (2.7.0 at least) touches the DSA
# classes when it imports dns.dnssecalgs.dsa, which it does on first use of
# any DNSSEC algorithm, so every adns tool would print the warning even
# though we never use DSA. Silence only that import, keyed on the warning's
# source module; any other DSA use still warns. Remove this once dnspython
# stops touching the DSA classes at import time (still does as of 2.9.2).
warnings.filterwarnings(
    "ignore",
    message="DSA is deprecated",
    category=CryptographyDeprecationWarning,
    module=r"dns\.dnssecalgs\.dsa",
)
