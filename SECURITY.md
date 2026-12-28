# Security

## Reporting a vulnerability

Please report security vulnerabilities privately. On GitHub, open this repository's **Security** tab and choose **Report a vulnerability**. Don't open a public issue.

Include the SDK version you used, the steps to reproduce the issue, and what happened. We prioritize reports of token forgery or improper token acceptance, token or secret leaks, and ways to read or tamper with a sealed session.

## What this SDK checks

- Access tokens and ID tokens are verified locally for signature validity, an exact `iss` match, `aud`, `exp`, and 30 seconds of leeway on `nbf` and `iat`. The `alg: none` algorithm is always rejected.
- Every sign-in uses PKCE (`S256`), `state`, and `nonce`, and verifies the `iss` parameter returned on the callback.
- Errors include a stable `Code` and never include a token, secret, or authorization code.

## Your responsibilities

- Keep `ClientSecret`, private keys, and session keys out of source control and logs.
- Ensure any custom `ICache` implementation is writable only by your application, because anyone who can write to that cache controls which signing keys your app trusts.
