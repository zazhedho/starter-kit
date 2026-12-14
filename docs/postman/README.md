# Postman collection

One file, `starter-kit.postman_collection.json`: import it once. Requests are grouped in top-level folders
(Health, Auth, MFA, Users, Roles, Permissions, Menus, Configurations, Audit Trails, Sessions, Media, Locations);
the Media and Locations folders belong to the example modules, so delete them with the module.

Collection variables to set (Collection > Variables):

| Variable | Set to |
|---|---|
| `base_url` | the service, `http://localhost:8080` by default |
| `access_token`, `refresh_token` | from the Login response; requests send `access_token` as the bearer token. The access token lives 15 minutes by default (`JWT_EXP_MINUTES`); Refresh Token and Change Password (which returns a fresh pair and ends all older tokens) store the new pair |
| `user_id`, `role_id`, `permission_id`, `menu_id`, `config_id`, `audit_id`, `session_id` | ids taken from list responses, used by the "by ID" requests |
| `media_id`, `location_sync_job_id` | from the upload and sync responses |
| `impersonation_token`, `reset_token`, `google_id_token` | only for the impersonation, password-reset and Google login requests (Google login also sends `oidc_nonce`) |
| `oidc_provider`, `oidc_id_token`, `oidc_nonce` | set to an allowed provider name and its ID token and fresh nonce |
| `mfa_token`, `mfa_code`, `mfa_backup_code` | MFA challenge from login and the TOTP or backup code for the next request |
| `verification_code`, `verification_token` | code or link token received by email; use the one matching `VERIFICATION_METHOD` |

Logout takes an optional `refresh_token` body, deleting your own account and changing your own email or phone need `current_password`, and Impersonate User needs a `reason`. Errors always carry `error` as a list of `{field, code, message}`.

The Media requests need `MEDIA_ENABLED=true`; Sessions, email verification and MFA need Redis. OIDC ID-token
replay protection also needs Redis. The routes themselves are documented in [`docs/modules/`](../modules/) and
pinned by each module's `routes_test.go`.
