# Reporting a vulnerability

Please do not open public issues or pull requests for security vulnerabilities.

Report them privately through GitHub: tab **Security**, then **Report a vulnerability**
(https://github.com/DGTL-Solutions/mailcover/security/advisories/new).

What happens next:

1. We confirm the report and turn it into a draft advisory.
2. The fix is developed in the advisory's temporary private fork. The reporter can work on it there.
3. After the merge, a signed release follows and is installed on the server via `mc-update`.
4. Then the advisory is published, with a CVE if needed. The reporter is credited if they wish.

Only the latest release is supported.
