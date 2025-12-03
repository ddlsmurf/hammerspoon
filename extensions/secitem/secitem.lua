--- === hs.secitem ===
---
--- Interface with apple's Security framework SecItem.
---
--- For the moment only `kGenerickSecClassGenericPassword` are supported... a bit...
---
--- ## Example use:
---
--- ```lua
--- service_name = "com.example.some.service"
--- hs.secitem.listGenericPasswordAccounts(service_name)           -- {}
--- hs.secitem.getGenericPassword(service_name, "acct")            -- nil
--- hs.secitem.setGenericPassword(service_name, "acct", "hunter2") -- nil
--- hs.secitem.getGenericPassword(service_name, "acct")            -- "hunter2"
--- hs.secitem.listGenericPasswordAccounts(service_name)           -- { "acct" }
--- hs.secitem.deleteGenericPassword(service_name, "acct")         -- nil
--- hs.secitem.deleteGenericPassword(service_name, "acct")         -- -25300
--- hs.secitem.stringForError(-25300) -- "The specified item could not be found in the keychain."
--- ```
local module = require("hs.secitem")

return module



