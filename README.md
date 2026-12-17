# auth-config

CLI and Go packages for storing local API credentials.

Supported providers:

- `google`: OAuth client credentials and named OAuth grants (`readonly`, `calendar`, `gmail-write`).
- `kite`: Kite Connect API key/secret, daily access token, and Zerodha console cookie.

Config files stay at the existing provider paths:

- Google: `~/.config/google/config.json`
- Kite: `~/.config/kite/config.json`

Files are written with mode 0600 inside 0700 directories. Tokens are never printed raw by `show`.

## Commands

```bash
auth-config google setup --grant gmail-write --account you@example.com
auth-config google setup --grant calendar --account you@example.com --force
auth-config google setup --grant readonly --account you@example.com
auth-config google refresh --grant gmail-write --account you@example.com
auth-config google show

auth-config kite setup
auth-config kite setup --console-cookie -
auth-config kite setup --no-console-cookie-capture
auth-config kite show

auth-config show
```

`--account` defaults to the only Google account already present in the config.

## Google grants

| Grant         | Token alias       | Scopes                                                     |
|---------------|-------------------|------------------------------------------------------------|
| `readonly`    | `google-readonly` | `drive.readonly`, `gmail.readonly`                         |
| `calendar`    | `google-calendar` | `calendar.events`                                          |
| `gmail-write` | `gmail-write`     | `mail.google.com`                                          |

Refresh behavior:

- Rejected refresh (`invalid_grant`, `invalid_client`, `unauthorized_client`, `deleted_client`) clears only the stored `refresh_token` and returns an auth error.
- Network and 5xx errors leave credentials untouched.
- `google refresh` forces a refresh even when the access token is still valid and saves the new access token and expiry.

## Kite setup

`auth-config kite setup` prompts for API key/secret when missing, runs the Kite Connect login flow to get a daily access token, and captures the console cookie by default. Use `--no-console-cookie-capture` for manual paste, or `--console-cookie -` to pipe a cookie on stdin.

Console cookie browser capture needs the Tampermonkey script in `scripts/zerodha-console-cookie-capture.user.js` installed with cookie access set to All.

## Library

Use `googleauth.Client(ctx, account, alias)` to get an `*http.Client` for a stored Google token. Use `kite.Load()` for Kite credentials and `kite.EnsureAccessToken()` to return today's UTC access token or run the Kite login flow and save a new one.
