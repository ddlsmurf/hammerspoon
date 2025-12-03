@import Cocoa ;
@import LuaSkin ;

static LSRefTable refTable = LUA_NOREF ;

static void printSecError(OSStatus error, NSString *prefix) {
    if (error == errSecSuccess) return ;
    NSString *msg = (__bridge_transfer NSString *)SecCopyErrorMessageString(error, NULL) ;
    NSLog(@"Keychain %@ error %d: %@", prefix, (int)error, msg ? msg : @"(Unknown)") ;
}

/// hs.secitem.setGenericPassword(service, account, password) -> nil or error_number
/// Function
/// Uses `SecItemAdd` to save a password of class `kSecClassGenericPassword`
/// Parameters:
///  * service - string - value for `kSecAttrService`
///  * accoun - string - value for `kSecAttrAccount`
///  * password - string
///
/// Returns:
///  * `nil` or an error code number
static int target_setGenericPassword(lua_State* L) {
    LuaSkin *skin = [LuaSkin sharedWithState:L] ;
    [skin checkArgs:LS_TSTRING, LS_TSTRING, LS_TSTRING, LS_TBREAK] ;
    NSString* service = [NSString stringWithUTF8String: luaL_checkstring(L, 1)] ;
    if (!service) return luaL_error(L, "service must be a valid UTF8 string") ;
    NSString* account = [NSString stringWithUTF8String: luaL_checkstring(L, 2)] ;
    if (!account) return luaL_error(L, "account must be a valid UTF8 string") ;
    NSString* password = [NSString stringWithUTF8String: luaL_checkstring(L, 3)] ;
    if (!password) return luaL_error(L, "password must be a valid UTF8 string") ;

    NSData *pwdData = [password dataUsingEncoding:NSUTF8StringEncoding] ;

    NSDictionary *addQuery = @{
        (__bridge id)kSecClass:             (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService:       service,
        (__bridge id)kSecAttrAccount:       account,
        (__bridge id)kSecValueData:         pwdData,
    } ;

    OSStatus addStatus = SecItemAdd((__bridge CFDictionaryRef)addQuery, NULL) ;
    if (addStatus == errSecDuplicateItem) {
        NSLog(@"Keychain SecItemAdd: item already exists - attempting update.") ;
        NSDictionary *findQuery = @{
            (__bridge id)kSecClass:          (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrService:    service,
            (__bridge id)kSecAttrAccount:    account,
        } ;
        NSDictionary *updateFields = @{ (__bridge id)kSecValueData: pwdData } ;
        OSStatus updateStatus = SecItemUpdate((__bridge CFDictionaryRef)findQuery,
                                              (__bridge CFDictionaryRef)updateFields) ;
        printSecError(updateStatus, @"SecItemUpdate") ;
        [skin pushNSObject:updateStatus ? @(updateStatus) : nil] ;
    } else {
        printSecError(addStatus, @"SecItemAdd") ;
        [skin pushNSObject:addStatus ? @(addStatus) : nil] ;
    }

    return 1;
}

/// hs.secitem.deleteGenericPassword(service, account) -> nil or error_number
/// Function
/// Uses `SecItemCopyMatching` to find a matching password of class `kSecClassGenericPassword`
/// Parameters:
///  * service - string - value for `kSecAttrService`
///  * account - string - value for `kSecAttrAccount`
///
/// Returns:
///  * `nil` or an error code number
static int target_deleteGenericPassword(lua_State* L) {
    LuaSkin *skin = [LuaSkin sharedWithState:L] ;
    [skin checkArgs:LS_TSTRING, LS_TSTRING, LS_TBREAK] ;
    NSString* service = [NSString stringWithUTF8String: luaL_checkstring(L, 1)] ;
    if (!service) return luaL_error(L, "service must be a valid UTF8 string") ;
    NSString* account = [NSString stringWithUTF8String: luaL_checkstring(L, 2)] ;
    if (!account) return luaL_error(L, "account must be a valid UTF8 string") ;

    NSDictionary *query = @{
        (__bridge id)kSecClass:          (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService:    service,
        (__bridge id)kSecAttrAccount:    account,
        (__bridge id)kSecReturnData:     @YES,
        (__bridge id)kSecMatchLimit:     (__bridge id)kSecMatchLimitOne,
    } ;

    OSStatus deleteStatus = SecItemDelete((__bridge CFDictionaryRef)query) ;
    printSecError(deleteStatus, @"SecItemDelete") ;
    [skin pushNSObject:deleteStatus ? @(deleteStatus) : nil] ;

    return 1 ;
}

/// hs.secitem.getGenericPassword(service, account) -> string, nil or an error_number
/// Function
/// Uses `SecItemCopyMatching` to find a matching password of class `kSecClassGenericPassword`
/// Parameters:
///  * service - string - value for `kSecAttrService`
///  * account - string - value for `kSecAttrAccount`
///
/// Returns:
///  * string, an error code number, or `nil` if no matching SecItem was found
static int target_getGenericPassword(lua_State* L) {
    LuaSkin *skin = [LuaSkin sharedWithState:L] ;
    [skin checkArgs:LS_TSTRING, LS_TSTRING, LS_TBREAK] ;
    NSString* service = [NSString stringWithUTF8String: luaL_checkstring(L, 1)] ;
    if (!service) return luaL_error(L, "service must be a valid UTF8 string") ;
    NSString* account = [NSString stringWithUTF8String: luaL_checkstring(L, 2)] ;
    if (!account) return luaL_error(L, "account must be a valid UTF8 string") ;

    NSDictionary *query = @{
        (__bridge id)kSecClass:          (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService:    service,
        (__bridge id)kSecAttrAccount:    account,
        (__bridge id)kSecReturnData:     @YES,
        (__bridge id)kSecMatchLimit:     (__bridge id)kSecMatchLimitOne,
    } ;

    CFTypeRef result = NULL ;
    OSStatus copyStatus = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result) ;

    if (copyStatus == errSecSuccess) {
        NSData *retrievedData = (__bridge_transfer NSData *)result ;
        NSString *retrievedPwd = [[NSString alloc] initWithData:retrievedData
                                                       encoding:NSUTF8StringEncoding] ;
        [skin pushNSObject:retrievedPwd] ;
    } if (copyStatus == errSecItemNotFound) {
        [skin pushNSObject:nil] ;
    } else {
        printSecError(copyStatus, @"SecItemCopyMatching (1)") ;
        [skin pushNSObject:@(copyStatus)] ;
    }

    return 1 ;
}

/// hs.secitem.listGenericPassword(service) -> table of strings, or an error_number
/// Function
/// Uses `SecItemCopyMatching` to find a matching accounts of class `kSecClassGenericPassword`
/// Parameters:
///  * service - string - value for `kSecAttrService`
///
/// Returns:
///  * table of strings, or an error code number
static int target_listGenericPasswordAccounts(lua_State* L) {
    LuaSkin *skin = [LuaSkin sharedWithState:L] ;
    [skin checkArgs:LS_TSTRING, LS_TBREAK] ;
    NSString* service = [NSString stringWithUTF8String: luaL_checkstring(L, 1)] ;
    if (!service) return luaL_error(L, "service must be a valid UTF8 string") ;

    NSDictionary *query = @{
        (__bridge id)kSecClass:            (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService:      service,
        (__bridge id)kSecReturnAttributes: @YES,
        (__bridge id)kSecMatchLimit:       (__bridge id)kSecMatchLimitAll,
    } ;

    CFTypeRef result = NULL ;
    OSStatus copyStatus = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result) ;

    if (copyStatus == errSecSuccess) {
        NSArray *items = (__bridge_transfer NSArray *)result ;
        NSMutableArray<NSString *> *accounts = [NSMutableArray arrayWithCapacity:items.count] ;
        for (NSDictionary *item in items) {
            NSString *account = item[(__bridge id)kSecAttrAccount] ;
            if (account != nil)
                [accounts addObject:account] ;
        }
        [skin pushNSObject:accounts] ;
    } else if (copyStatus == errSecItemNotFound) {
        [skin pushNSObject:@[]] ;
    } else {
        printSecError(copyStatus, @"SecItemCopyMatching (All)") ;
        [skin pushNSObject:@(copyStatus)] ;
    }

    return 1 ;
}

/// hs.secitem.stringForError(code) -> string or nil
/// Function
/// Uses `SecCopyErrorMessageString` to return a message for a given error_number
///
/// Parameters:
///  * error_number - A number that often comes from the return of other functions in this module
///
/// Returns:
///  * The error message if known, or `nil`
static int target_stringForError(lua_State* L) {
    LuaSkin *skin = [LuaSkin sharedWithState:L] ;
    [skin checkArgs:LS_TNUMBER, LS_TBREAK] ;
    OSStatus code = (OSStatus)lua_tonumber(L, 1) ;
    NSString *msg = (__bridge_transfer NSString *)SecCopyErrorMessageString(code, NULL) ;
    [skin pushNSObject:msg] ;
    return 1;
}

// Functions for returned object when module loads
static const luaL_Reg secitemlib[] = {
    {"getGenericPassword", target_getGenericPassword},
    {"setGenericPassword", target_setGenericPassword},
    {"listGenericPasswordAccounts", target_listGenericPasswordAccounts},
    {"deleteGenericPassword", target_deleteGenericPassword},
    {"stringForError", target_stringForError},
    {NULL, NULL}
};

int luaopen_hs_libsecitem(lua_State* L) {
    LuaSkin *skin = [LuaSkin sharedWithState:L] ;
    refTable = [skin registerLibrary:"hs.secitem" functions:secitemlib metaFunctions:nil] ;
    return 1;
}
