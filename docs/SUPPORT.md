# Supported environments

Release binaries are built on CI for Linux x86_64 (musl) and Windows x86_64
(MSVC). A macOS source build is a development configuration. The table describes
the code and fixture coverage. See [Testing](TESTING.md) for the limits of that
evidence.

| Check | Host | Access and network position | Scope and limits |
| --- | --- | --- | --- |
| LDAP | Linux, Windows | Standard domain account and network access to the configured DC | Reads visible directory attributes. Coverage depends on the account's read permissions. |
| Kerberos | Linux, Windows | Standard domain account and access to the configured KDC | Evaluates supported directory and KDC signals. Keytab and cached credentials are outside the supported login methods. |
| Passive observation | Linux, Windows | AD command-line inputs and a host on the segment being observed | Broadcast observations are limited to the local segment and observation window. The optional raw capture additionally depends on the capture driver and OS permissions. |
| Email DNS | Linux, Windows | Standard local user and access to the selected DNS resolver | Uses an explicit domain and a bounded selector set. Results reflect the resolver's view. |
| TLS | Linux, Windows | Standard local user and TCP reachability to each named endpoint | Probes versions and ciphers. Leaf validity is extracted when visible in TLS 1.2. Chain and hostname validation are outside this check. |
| Unix file permissions | Linux release binary; Unix source builds | Standard local user with access to the explicitly named paths | Inspects Unix mode bits within traversal limits. Symlinks, file contents, and Windows ACLs are outside this check. |
| Web headers | Linux, Windows | Standard local user and HTTP(S) reachability to the exact authorised URL | Samples response metadata with HEAD and a bounded fallback where needed. Redirect destinations and application behaviour are outside this check. |
| WordPress | Linux, Windows | Standard local user and HTTP(S) reachability to the exact authorised site root | Samples the root response and three fixed public paths. Findings describe observed exposure. |
| Local Web UI | Linux, Windows | Standard local user, browser on the same host, and HTTP(S) reachability to the authorised target | Listens on loopback, accepts one acknowledged Web or WordPress target, and stores no results. |

The DNS, TLS, file-permission, Web, and WordPress CLI modules can run without
an AD account or DC when selected on their own or together. See the
[Web and WordPress evidence contract](POSTURE_EVIDENCE.md) for outcome and
request-count semantics.
