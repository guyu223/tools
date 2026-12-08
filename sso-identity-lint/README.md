# sso-identity-lint

A small static linter for a recurring SSO mistake: external authentication
succeeds, then the application selects an account by a request-supplied
username and calls a login function in "the caller already authenticated"
mode, so the local password is never checked.

## Rule

A directory is reported as a hit when it contains all three:

- `external_auth`: a request to an identity provider (`wp-json/wp/v2/users/me`,
  OAuth/userinfo, Hybridauth, Basic auth);
- `no_pass_login`: `login(true)` / `login(1)` / `login($noPass)`;
- `username_lookup`: `createUserIfNotExists(...)`, `new User(0, ...)`, or
  `userExists(...)`;

and no binding marker (`externalOptions`, `getExternalOption`,
`getBoundUserId`, `getBindingValue`, `socialLogin`).

Point it at a login-plugin directory. A binding marker anywhere in the scanned
tree suppresses the hit, so scanning the whole application is not useful.

## Usage

```bash
python3 sso_identity_lint.py /path/to/plugin/LoginWordPress
python3 sso_identity_lint.py --json /path/to/plugin/LoginWordPress
```

Exit code `1` on a hit, `0` otherwise, `2` on a missing path.

## Validation

- AVideo `v29.8.0` `plugin/LoginWordPress` → hit: `wp-json/wp/v2/users/me`,
  `login(true, false, true)` at `LoginWordPress.php:160`,
  `createUserIfNotExists` at `:153`, no binding marker.
- AVideo `v29.9.0` same directory → no hit: `getBoundUserId` / `externalOptions`
  are present.
- `wordpress-social-login` (Hybridauth-based) → no hit: the external-auth marker is present, but neither `login(true)` nor a username lookup is, so the rule does not fire.

## Limits

- It is a lexical rule, not a PHP AST/data-flow analysis. It can miss a
  cross-file chain when the external auth and the login call live in separate
  plugins with no shared marker.
- It does not prove exploitability. It points at the code to read; the
  account-binding check and the request path still need to be verified by hand.
- A binding marker in a comment or a dead branch suppresses the hit. Read the
  reported lines before dismissing it.

## License

MIT. See LICENSE.
