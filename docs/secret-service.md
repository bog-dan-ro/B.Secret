# The Secret Service shim

`bsecretd` serves `org.freedesktop.secrets` (the freedesktop.org Secret Service API, which libsecret,
QtKeychain and the programs using them speak) on the session bus B.QS starts, and nowhere else. Code:
`src/broker/SecretService.*` (the calls) and `SecretServiceWire.*` (their D-Bus types); bus config:
`data/dbus/`; tests: `tests/SecretServiceTests.cpp`.

Each D-Bus call becomes native requests ([protocols.md](protocols.md) §1) that the broker sends to the
core with the caller's identity, exactly as for a native client: the same owner ids (the program's
executable), the same consent prompts drawn by B.QS, the same refusals. A program sees only its own
items, whichever of the two APIs stored them.

## The bus

- **Which bus**: the one `$DBUS_SESSION_BUS_ADDRESS` names when the core starts the broker, which B.QS
  sets to its own bus. Without that variable the broker serves only the native socket; it never falls back
  to the systemd user bus (`$XDG_RUNTIME_DIR/bus`), where gnome-keyring may run.
- **The name**: requested without queueing and without allowing replacement. If another program already
  owns it, the broker logs that program's executable and serves the native socket only.
- **No activation**: B.QS starts the core, which starts the broker. B.Secret's bus config
  (`share/bsecret/dbus-1/session.conf`, exported to CMake as `BSecret_SESSION_BUS_CONFIG`; B.QS's
  `startbqs` passes it to `dbus-run-session --config-file`) lists B.Secret's service directory first, with
  an activation file for `org.freedesktop.secrets` that runs `/bin/false`: it hides any other provider's
  file for the name (gnome-keyring ships one), and a request before the broker owns the name fails at
  once instead of starting another provider. Other names of other providers (`org.gnome.keyring`,
  `org.kde.secretservicecompat`, …) are left alone; one started through them waits in line for the name
  and would get it if the broker restarted.
- **No monitoring**: the same config refuses `BecomeMonitor` and eavesdropping on the whole bus, since a
  released secret crosses it in plain form. (`dbus-monitor` and Bustle therefore do not work in a B.QS
  session; `BQS_NO_SECRET=1 startbqs` gives a stock bus and no B.Secret.)

## Identity

Per call: `GetConnectionCredentials(sender)` → `ProcessFD` → the same pidfd identity as the native socket
(`src/identity`), and `UnixUserID` must be the broker's own uid. `ProcessID` is never used; a bus that
does not give a `ProcessFD` gets every vault call refused (`AccessDenied`). The bus pins the pidfd when the
client connects, so the exec limit described in `src/identity/Identity.hpp` applies as it does to the
native socket.

## Objects

| Path | What |
|---|---|
| `/org/freedesktop/secrets` | the service |
| `/org/freedesktop/secrets/collection/default` | the one collection, label "Default"; also answers as `/org/freedesktop/secrets/aliases/default` and `…/aliases/login` |
| `/org/freedesktop/secrets/collection/default/<32 hex digits>` | an item: the caller's entry with that id. Another program's id, or none, is `NoSuchObject` |
| `/org/freedesktop/secrets/session/<the caller's unique name, path-encoded>` | the caller's session |

Every item the caller owns appears in the one collection, whatever native collection it was stored in;
items created here are stored in the native collection `default` (the CLI's default).

## Calls

| Interface | Call | What it does |
|---|---|---|
| Service | `OpenSession` | `plain` only: returns the caller's session path. Any other algorithm → `NotSupported` (libsecret then asks for `plain`) |
| | `SearchItems` | native `Search` in every collection → the caller's matching items as *unlocked*; *locked* is always empty |
| | `GetSecrets` | per item: native `Item` (its content type), then `Get` (the consent prompt). An item not found or refused is left out; a cancelled unlock ends the call |
| | `Unlock`, `Lock` | native `Unlock` / `Lock` (the whole vault); the objects are echoed, prompt `/` |
| | `ReadAlias` | `default`, `login` → the collection; anything else → `/` |
| | `CreateCollection` | the existing collection, prompt `/` (no new collection is ever made) |
| | `SetAlias` | `NotSupported` |
| Collection | `CreateItem` | native `Store` (collection `default`, `replace` as given) → item path, prompt `/` |
| | `SearchItems` | as the service's, one list |
| | `Delete` | `NotSupported` |
| Item | `GetSecret` | native `Item` then `Get` (the consent prompt) |
| | `SetSecret` | native `Update` of the value and its content type (no consent) |
| | `Delete` | native `Delete` → prompt `/` |
| Session | `Close` | nothing (a plain session holds no state) |
| Properties | `Get`, `GetAll`, `Set` | service: `Collections`. Collection: `Items` (a native `Search`, which unlocks), `Locked` (native `Status`, which does not), `Label`, `Created`/`Modified` (0). Item: `Label`, `Attributes`, `Created`, `Modified` (native `Item`), `Locked` (false); `Set` of `Label` or `Attributes` → native `Update` |
| Introspectable | `Introspect` | fixed XML per object kind |

Anything else, including gnome-keyring's own extensions, is `UnknownMethod`.

- **Secrets**: the secret struct's session must be the caller's own path (`NoSession` otherwise); its
  parameters are empty (plain); values are at most 60 KiB (`LimitsExceeded`).
- **Waiting**: a call that needs the vault is answered when the core has answered, unlock and consent
  prompts included; there are no Prompt objects. A client's D-Bus timeout (25 s by default in GDBus, QtDBus
  and sd-bus) bounds how long the user may take: the core still finishes the call (an unlock stays), but
  the client has given up. The core handles one request at a time, so a call can also wait for another
  program's prompt.
- **Consent**: each secret released (`GetSecret`, each item of `GetSecrets`) is one native `Get`, so B.QS
  asks unless "allow until locked" was given for that item. `secret-tool search` loads every secret twice
  (`GetSecrets`, then `GetSecret`): two prompts with "allow once".
- **No signals**: `ItemCreated`, `ItemDeleted`, `PropertiesChanged` and the like are broadcasts and would
  show one program's item paths to every listener.
- **Errors**: `NotFound` → `org.freedesktop.Secret.Error.NoSuchObject`; `Policy` (refused, cancelled) →
  `org.freedesktop.DBus.Error.AccessDenied`; `TooLarge` → `…LimitsExceeded`; `Malformed` → `…InvalidArgs`;
  anything else → `…Failed`. At most 64 calls may wait for the core (`LimitsExceeded` beyond).
- **Memory**: the broker holds no keys; a released value passes through sd-bus's message buffers, which
  are freed without wiping (the broker's own copies are wiped), as it passes through the native socket's.
