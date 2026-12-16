##! xbits Batch 1 site policy for Zeek 9.0.2 (frozen in-repo copy).
##! The notice framework is intentionally unloaded: this file must never load
##! any script that pulls in notice actions, types, or log streams/counters.
##! The upstream site/local.zeek is not used because its policy loads pull in
##! notice-dependent scripts.

# Installation-wide salt value used in file ID digests.
redef digest_salt = "xbits-zeek-902-batch1-site";

# Batch 1 site scripts. weird emits on stream=weird; raw plugin tap emits exact
# raw HTTP header bytes on stream=raw; structured HTTP emits non-secret metadata
# (and http.auth/raw_ref) on stream=meta. The default plaintext "http" log
# stream is removed in the frozen base/protocols/http/main.zeek override below
# so it can never leak URI query tokens or Basic username into meta.
@load ./xbits-weird-only.zeek
@load ./xbits-capture-loss.zeek
@load ./xbits-http-raw.zeek
@load ./xbits-http-structured.zeek
