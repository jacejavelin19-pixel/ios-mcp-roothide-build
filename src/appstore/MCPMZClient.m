#import "MCPMZClient.h"
#import "MCPProcessUtil.h"
#import "MCPLogger.h"
#import <CommonCrypto/CommonCryptor.h>
#import <CommonCrypto/CommonDigest.h>
#import <CommonCrypto/CommonHMAC.h>
#import <CommonCrypto/CommonKeyDerivation.h>
#import <Security/Security.h>
#import <dlfcn.h>
#import <errno.h>
#import <fcntl.h>
#include <math.h>
#import <stdlib.h>
#import <string.h>
#import <sys/stat.h>
#import <sys/sysctl.h>
#import <unistd.h>
#import <zlib.h>

#define MCP_MZ_KEYCHAIN_SERVICE       @"com.witchan.ios-mcp.appstore.mz"
#define MCP_MZ_KEYCHAIN_ACCT_SESSION  @"active_session"
#define MCP_MZ_KEYCHAIN_ACCT_WRAPKEY  @"session_wrap_key"
#define MCP_MZ_SESSION_FILE_REL       @"/var/mobile/Library/ios-mcp/.mz_session.enc"
#define MCP_MZ_IPA_CACHE_REL          @"/var/mobile/Library/Caches/ios-mcp-work/ipa"
#define MCP_MZ_AUTH_URL_FAST          @"https://auth.itunes.apple.com/auth/v1/native/fast"
#define MCP_MZ_AUTH_URL_LEGACY        @"https://p25-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate"
#define MCP_MZ_BUY_URL                @"https://buy.itunes.apple.com/WebObjects/MZBuy.woa/wa/buyProduct"
#define MCP_MZ_DOWNLOAD_URL           @"https://p25-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct"
#define MCP_MZ_DEFAULT_HOST_IPATOOL   @"http://127.0.0.1:8090/host/ipatool_download"
#define MCP_MZ_PENDING_2FA_TTL_SEC    300.0
#define MCP_MZ_DEFAULT_UA             @"Configurator/2.17 (Macintosh; OS X 15.2; 24C101) AppleWebKit/0620.1.16.11.6"

typedef CCCryptorStatus (*MCPGCMOneshotEncryptFn)(CCAlgorithm alg, const void *key, size_t keyLength,
                                                  const void *iv, size_t ivLen,
                                                  const void *aData, size_t aDataLen,
                                                  const void *dataIn, size_t dataInLength,
                                                  void *cipherOut, void *tagOut, size_t *tagLength);
typedef CCCryptorStatus (*MCPGCMOneshotDecryptFn)(CCAlgorithm alg, const void *key, size_t keyLength,
                                                  const void *iv, size_t ivLen,
                                                  const void *aData, size_t aDataLen,
                                                  const void *dataIn, size_t dataInLength,
                                                  void *dataOut, const void *tagIn, size_t tagLength);

static NSString *MCPMZHexString(const uint8_t *bytes, size_t len) {
    static const char kHex[] = "0123456789abcdef";
    char *buf = malloc(len * 2 + 1);
    if (!buf) return @"";
    for (size_t i = 0; i < len; i++) {
        buf[i * 2] = kHex[(bytes[i] >> 4) & 0x0F];
        buf[i * 2 + 1] = kHex[bytes[i] & 0x0F];
    }
    buf[len * 2] = '\0';
    NSString *out = [NSString stringWithUTF8String:buf] ?: @"";
    free(buf);
    return out;
}

static NSString *MCPMZMaskAccount(NSString *appleId) {
    if (!appleId.length) return @"";
    NSRange at = [appleId rangeOfString:@"@"];
    if (at.location != NSNotFound && at.location > 1) {
        return [NSString stringWithFormat:@"%@***%@", [appleId substringToIndex:1], [appleId substringFromIndex:at.location]];
    }
    if (appleId.length > 2) {
        return [NSString stringWithFormat:@"%@***", [appleId substringToIndex:2]];
    }
    return @"***";
}

static NSString *MCPMZGenerateGUID(void) {
    uint8_t bytes[6] = {0};
    if (SecRandomCopyBytes(kSecRandomDefault, sizeof(bytes), bytes) != errSecSuccess) {
        for (int i = 0; i < 6; i++) bytes[i] = (uint8_t)arc4random_uniform(256);
    }
    return [[MCPMZHexString(bytes, sizeof(bytes)) uppercaseString] copy];
}

static BOOL MCPMZConstantTimeEqual(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

static NSString *MCPMZSessionFilePath(void) {
    return MCPResolvedJailbreakPath(MCP_MZ_SESSION_FILE_REL);
}

static NSData *MCPMZLoadKeychainData(NSString *account, OSStatus *outStatus) {
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: MCP_MZ_KEYCHAIN_SERVICE,
        (__bridge id)kSecAttrAccount: account,
        (__bridge id)kSecReturnData: @YES,
        (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne
    };
    CFTypeRef item = NULL;
    OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)query, &item);
    if (outStatus) *outStatus = st;
    if (st != errSecSuccess || !item) return nil;
    NSData *data = CFBridgingRelease(item);
    return [data isKindOfClass:[NSData class]] ? data : nil;
}

static OSStatus MCPMZSaveKeychainData(NSString *account, NSData *data) {
    if (!data) return errSecParam;
    NSDictionary *match = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: MCP_MZ_KEYCHAIN_SERVICE,
        (__bridge id)kSecAttrAccount: account
    };
    NSDictionary *attrs = @{
        (__bridge id)kSecValueData: data,
        (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    };
    OSStatus st = SecItemUpdate((__bridge CFDictionaryRef)match, (__bridge CFDictionaryRef)attrs);
    if (st == errSecItemNotFound) {
        NSMutableDictionary *add = [match mutableCopy];
        [add addEntriesFromDictionary:attrs];
        st = SecItemAdd((__bridge CFDictionaryRef)add, NULL);
    }
    return st;
}

static void MCPMZDeleteKeychainData(NSString *account) {
    NSDictionary *match = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: MCP_MZ_KEYCHAIN_SERVICE,
        (__bridge id)kSecAttrAccount: account
    };
    SecItemDelete((__bridge CFDictionaryRef)match);
}

static NSData *MCPMZDeriveFallbackKey(const uint8_t salt[16]) {
    NSData *wrapSeed = MCPMZLoadKeychainData(MCP_MZ_KEYCHAIN_ACCT_WRAPKEY, NULL);
    if (wrapSeed.length < 32) {
        NSMutableData *fresh = [NSMutableData dataWithLength:32];
        if (SecRandomCopyBytes(kSecRandomDefault, 32, fresh.mutableBytes) == errSecSuccess &&
            MCPMZSaveKeychainData(MCP_MZ_KEYCHAIN_ACCT_WRAPKEY, fresh) == errSecSuccess) {
            wrapSeed = fresh;
        }
    }
    if (wrapSeed.length < 32) {
        // Device-bound deterministic material fallback when Keychain entitlements are unavailable
        NSMutableData *mat = [NSMutableData data];
        char hostBuf[128] = {0};
        size_t hostLen = sizeof(hostBuf);
        if (sysctlbyname("kern.hostname", hostBuf, &hostLen, NULL, 0) == 0 && hostLen > 0) {
            [mat appendBytes:hostBuf length:strnlen(hostBuf, sizeof(hostBuf))];
        }
        char modelBuf[128] = {0};
        size_t modelLen = sizeof(modelBuf);
        if (sysctlbyname("hw.machine", modelBuf, &modelLen, NULL, 0) == 0 && modelLen > 0) {
            [mat appendBytes:modelBuf length:strnlen(modelBuf, sizeof(modelBuf))];
        }
        const char *tag = "com.witchan.ios-mcp.mz.session.v3";
        [mat appendBytes:tag length:strlen(tag)];
        wrapSeed = mat;
    }

    NSMutableData *derived = [NSMutableData dataWithLength:32];
    int rc = CCKeyDerivationPBKDF(kCCPBKDF2,
                                  (const char *)wrapSeed.bytes, wrapSeed.length,
                                  salt, 16,
                                  kCCPRFHmacAlgSHA256,
                                  100000,
                                  derived.mutableBytes, derived.length);
    return (rc == kCCSuccess) ? derived : nil;
}

static NSData *MCPMZEncryptBlob(NSData *plaintext) {
    if (!plaintext.length) return nil;
    uint8_t salt[16] = {0};
    if (SecRandomCopyBytes(kSecRandomDefault, sizeof(salt), salt) != errSecSuccess) return nil;
    NSData *key = MCPMZDeriveFallbackKey(salt);
    if (key.length != 32) return nil;

    MCPGCMOneshotEncryptFn gcmEnc = (MCPGCMOneshotEncryptFn)dlsym(RTLD_DEFAULT, "CCCryptorGCMOneshotEncrypt");
    if (gcmEnc) {
        uint8_t iv[12] = {0};
        uint8_t tag[16] = {0};
        size_t tagLen = sizeof(tag);
        if (SecRandomCopyBytes(kSecRandomDefault, sizeof(iv), iv) != errSecSuccess) return nil;
        NSMutableData *ct = [NSMutableData dataWithLength:plaintext.length];
        CCCryptorStatus st = gcmEnc(kCCAlgorithmAES, key.bytes, key.length,
                                    iv, sizeof(iv),
                                    "MZCG", 4,
                                    plaintext.bytes, plaintext.length,
                                    ct.mutableBytes, tag, &tagLen);
        if (st == kCCSuccess && tagLen == sizeof(tag)) {
            NSMutableData *out = [NSMutableData dataWithCapacity:4 + 16 + 12 + 16 + ct.length];
            [out appendBytes:"MZCG" length:4];
            [out appendBytes:salt length:16];
            [out appendBytes:iv length:12];
            [out appendBytes:tag length:16];
            [out appendData:ct];
            return out;
        }
    }

    // Public CommonCrypto fallback: AES-256-CBC + HMAC-SHA256 (Encrypt-then-MAC)
    uint8_t iv[16] = {0};
    if (SecRandomCopyBytes(kSecRandomDefault, sizeof(iv), iv) != errSecSuccess) return nil;
    NSMutableData *ct = [NSMutableData dataWithLength:plaintext.length + kCCBlockSizeAES128];
    size_t outLen = 0;
    CCCryptorStatus st = CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding,
                                 key.bytes, key.length, iv,
                                 plaintext.bytes, plaintext.length,
                                 ct.mutableBytes, ct.length, &outLen);
    if (st != kCCSuccess) return nil;
    ct.length = outLen;

    uint8_t mac[CC_SHA256_DIGEST_LENGTH];
    CCHmacContext ctx;
    CCHmacInit(&ctx, kCCHmacAlgSHA256, key.bytes, key.length);
    CCHmacUpdate(&ctx, "MZCH", 4);
    CCHmacUpdate(&ctx, salt, 16);
    CCHmacUpdate(&ctx, iv, 16);
    CCHmacUpdate(&ctx, ct.bytes, ct.length);
    CCHmacFinal(&ctx, mac);

    NSMutableData *out = [NSMutableData dataWithCapacity:4 + 16 + 16 + CC_SHA256_DIGEST_LENGTH + ct.length];
    [out appendBytes:"MZCH" length:4];
    [out appendBytes:salt length:16];
    [out appendBytes:iv length:16];
    [out appendBytes:mac length:CC_SHA256_DIGEST_LENGTH];
    [out appendData:ct];
    return out;
}

static NSData *MCPMZDecryptBlob(NSData *blob) {
    if (blob.length < 4 + 16 + 12 + 16) return nil;
    const uint8_t *p = (const uint8_t *)blob.bytes;
    if (memcmp(p, "MZCG", 4) == 0) {
        if (blob.length < 48) return nil;
        const uint8_t *salt = p + 4;
        const uint8_t *iv = p + 20;
        const uint8_t *tag = p + 32;
        const uint8_t *ct = p + 48;
        size_t ctLen = blob.length - 48;
        NSData *key = MCPMZDeriveFallbackKey(salt);
        MCPGCMOneshotDecryptFn gcmDec = (MCPGCMOneshotDecryptFn)dlsym(RTLD_DEFAULT, "CCCryptorGCMOneshotDecrypt");
        if (!gcmDec || key.length != 32) return nil;
        NSMutableData *pt = [NSMutableData dataWithLength:ctLen];
        CCCryptorStatus st = gcmDec(kCCAlgorithmAES, key.bytes, key.length,
                                    iv, 12, "MZCG", 4,
                                    ct, ctLen, pt.mutableBytes, tag, 16);
        return (st == kCCSuccess) ? pt : nil;
    }
    if (memcmp(p, "MZCH", 4) == 0) {
        if (blob.length < 4 + 16 + 16 + CC_SHA256_DIGEST_LENGTH) return nil;
        const uint8_t *salt = p + 4;
        const uint8_t *iv = p + 20;
        const uint8_t *tag = p + 36;
        const uint8_t *ct = p + 68;
        size_t ctLen = blob.length - 68;
        NSData *key = MCPMZDeriveFallbackKey(salt);
        if (key.length != 32) return nil;
        uint8_t mac[CC_SHA256_DIGEST_LENGTH];
        CCHmacContext ctx;
        CCHmacInit(&ctx, kCCHmacAlgSHA256, key.bytes, key.length);
        CCHmacUpdate(&ctx, "MZCH", 4);
        CCHmacUpdate(&ctx, salt, 16);
        CCHmacUpdate(&ctx, iv, 16);
        CCHmacUpdate(&ctx, ct, ctLen);
        CCHmacFinal(&ctx, mac);
        if (!MCPMZConstantTimeEqual(mac, tag, CC_SHA256_DIGEST_LENGTH)) return nil;
        NSMutableData *pt = [NSMutableData dataWithLength:ctLen + kCCBlockSizeAES128];
        size_t outLen = 0;
        CCCryptorStatus st = CCCrypt(kCCDecrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding,
                                     key.bytes, key.length, iv, ct, ctLen,
                                     pt.mutableBytes, pt.length, &outLen);
        if (st != kCCSuccess) return nil;
        pt.length = outLen;
        return pt;
    }
    return nil;
}

#pragma mark - Pure C + zlib PKZIP Reader / Injector

static uint16_t MCPZipU16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t MCPZipU32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void MCPZipWriteU16(NSMutableData *d, uint16_t v) {
    uint8_t b[2] = { (uint8_t)(v & 0xFF), (uint8_t)((v >> 8) & 0xFF) };
    [d appendBytes:b length:2];
}

static void MCPZipWriteU32(NSMutableData *d, uint32_t v) {
    uint8_t b[4] = {
        (uint8_t)(v & 0xFF), (uint8_t)((v >> 8) & 0xFF),
        (uint8_t)((v >> 16) & 0xFF), (uint8_t)((v >> 24) & 0xFF)
    };
    [d appendBytes:b length:4];
}

@interface MCPZipEntryObj : NSObject
@property (nonatomic, copy) NSString *name;
@property (nonatomic, assign) uint16_t versionMade;
@property (nonatomic, assign) uint16_t versionNeeded;
@property (nonatomic, assign) uint16_t flags;
@property (nonatomic, assign) uint16_t method;
@property (nonatomic, assign) uint16_t modTime;
@property (nonatomic, assign) uint16_t modDate;
@property (nonatomic, assign) uint32_t crc;
@property (nonatomic, assign) uint32_t compSize;
@property (nonatomic, assign) uint32_t uncompSize;
@property (nonatomic, assign) uint32_t extAttrs;
@property (nonatomic, assign) uint32_t localHeaderOffset;
@property (nonatomic, assign) uint32_t dataOffset;
@end

@implementation MCPZipEntryObj
@end

static NSData *MCPZipInflateEntry(const uint8_t *src, uint32_t compSize, uint16_t method, uint32_t uncompSize) {
    if (method == 0) {
        return [NSData dataWithBytes:src length:compSize];
    }
    if (method != 8) return nil;
    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    zs.next_in = (Bytef *)src;
    zs.avail_in = compSize;
    if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) return nil;
    NSMutableData *out = [NSMutableData dataWithCapacity:MAX(uncompSize, 1024U)];
    uint8_t chunk[16384];
    int rc = Z_OK;
    while (rc == Z_OK) {
        zs.next_out = chunk;
        zs.avail_out = sizeof(chunk);
        rc = inflate(&zs, 0);
        size_t got = sizeof(chunk) - zs.avail_out;
        if (got > 0) [out appendBytes:chunk length:got];
    }
    inflateEnd(&zs);
    return (rc == Z_STREAM_END) ? out : nil;
}

static NSData *MCPZipDeflateData(NSData *plain, uint16_t *outMethod) {
    if (plain.length == 0) {
        if (outMethod) *outMethod = 0;
        return [NSData data];
    }
    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    if (deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        if (outMethod) *outMethod = 0;
        return plain;
    }
    zs.next_in = (Bytef *)plain.bytes;
    zs.avail_in = (uInt)plain.length;
    NSMutableData *out = [NSMutableData dataWithCapacity:plain.length];
    uint8_t chunk[16384];
    int rc = Z_OK;
    while (rc == Z_OK) {
        zs.next_out = chunk;
        zs.avail_out = sizeof(chunk);
        rc = deflate(&zs, Z_FINISH);
        size_t got = sizeof(chunk) - zs.avail_out;
        if (got > 0) [out appendBytes:chunk length:got];
    }
    deflateEnd(&zs);
    if (rc == Z_STREAM_END && out.length < plain.length) {
        if (outMethod) *outMethod = 8;
        return out;
    }
    if (outMethod) *outMethod = 0;
    return plain;
}

static void MCPZipAppendStoredOrDeflated(NSFileHandle *outFH,
                                         uint64_t *ioOffset,
                                         NSMutableData *cdBuf,
                                         uint16_t *ioCount,
                                         NSString *entryName,
                                         NSData *rawPayload,
                                         BOOL useDeflate,
                                         uint16_t preMethod,
                                         uint32_t preCRC,
                                         uint32_t preUncompSize,
                                         uint16_t modTime,
                                         uint16_t modDate,
                                         uint32_t extAttrs) {
    NSData *nameData = [entryName dataUsingEncoding:NSUTF8StringEncoding];
    if (!nameData.length) return;
    uint16_t method = preMethod;
    uint32_t crc = preCRC;
    uint32_t uncompLen = preUncompSize;
    NSData *writeData = rawPayload ?: [NSData data];

    if (useDeflate) {
        crc = (uint32_t)crc32(0L, Z_NULL, 0);
        if (writeData.length > 0) crc = (uint32_t)crc32(crc, writeData.bytes, (uInt)writeData.length);
        uncompLen = (uint32_t)writeData.length;
        writeData = MCPZipDeflateData(writeData, &method);
    }

    uint32_t compLen = (uint32_t)writeData.length;
    uint32_t localOff = (uint32_t)(*ioOffset);

    NSMutableData *lfh = [NSMutableData dataWithCapacity:30 + nameData.length];
    MCPZipWriteU32(lfh, 0x04034B50U);
    MCPZipWriteU16(lfh, 20);
    MCPZipWriteU16(lfh, 0);
    MCPZipWriteU16(lfh, method);
    MCPZipWriteU16(lfh, modTime);
    MCPZipWriteU16(lfh, modDate);
    MCPZipWriteU32(lfh, crc);
    MCPZipWriteU32(lfh, compLen);
    MCPZipWriteU32(lfh, uncompLen);
    MCPZipWriteU16(lfh, (uint16_t)nameData.length);
    MCPZipWriteU16(lfh, 0);
    [lfh appendData:nameData];

    [outFH writeData:lfh];
    if (writeData.length > 0) [outFH writeData:writeData];
    *ioOffset += lfh.length + writeData.length;

    MCPZipWriteU32(cdBuf, 0x02014B50U);
    MCPZipWriteU16(cdBuf, 0x0314);
    MCPZipWriteU16(cdBuf, 20);
    MCPZipWriteU16(cdBuf, 0);
    MCPZipWriteU16(cdBuf, method);
    MCPZipWriteU16(cdBuf, modTime);
    MCPZipWriteU16(cdBuf, modDate);
    MCPZipWriteU32(cdBuf, crc);
    MCPZipWriteU32(cdBuf, compLen);
    MCPZipWriteU32(cdBuf, uncompLen);
    MCPZipWriteU16(cdBuf, (uint16_t)nameData.length);
    MCPZipWriteU16(cdBuf, 0);
    MCPZipWriteU16(cdBuf, 0);
    MCPZipWriteU16(cdBuf, 0);
    MCPZipWriteU16(cdBuf, 0);
    MCPZipWriteU32(cdBuf, extAttrs);
    MCPZipWriteU32(cdBuf, localOff);
    [cdBuf appendData:nameData];
    (*ioCount)++;
}

@interface MCPMZClient () <NSURLSessionDownloadDelegate>
@property (nonatomic, strong) NSLock *lock;
@property (nonatomic, strong, nullable) NSMutableDictionary *pending2FA;
@property (nonatomic, copy, nullable) MCPMZProgressHandler activeProgress;
@property (nonatomic, strong, nullable) dispatch_semaphore_t activeDownloadSem;
@property (nonatomic, strong, nullable) NSError *activeDownloadError;
@property (nonatomic, strong, nullable) NSURL *activeDownloadTempURL;
@property (nonatomic, assign) uint64_t activeDownloadResumeOffset;
@end

@implementation MCPMZClient

+ (instancetype)sharedInstance {
    static MCPMZClient *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[MCPMZClient alloc] init];
    });
    return instance;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _lock = [[NSLock alloc] init];
    }
    return self;
}

#pragma mark - Encrypted Session Storage (Keychain + AES-256 Fallback)

- (BOOL)saveSessionDict:(NSDictionary *)session backend:(NSString **)outBackend error:(NSString **)error {
    if (!session) return NO;
    NSError *jsonErr = nil;
    NSData *plain = [NSJSONSerialization dataWithJSONObject:session options:0 error:&jsonErr];
    if (!plain) {
        if (error) *error = jsonErr.localizedDescription ?: @"Failed to serialize MZ session";
        return NO;
    }

    OSStatus kcSt = MCPMZSaveKeychainData(MCP_MZ_KEYCHAIN_ACCT_SESSION, plain);
    if (kcSt == errSecSuccess) {
        unlink(MCPMZSessionFilePath().fileSystemRepresentation);
        if (outBackend) *outBackend = @"keychain_mz";
        return YES;
    }

    NSData *enc = MCPMZEncryptBlob(plain);
    if (!enc) {
        if (error) *error = @"Failed to encrypt MZ session fallback blob";
        return NO;
    }
    NSString *path = MCPMZSessionFilePath();
    NSString *dir = [path stringByDeletingLastPathComponent];
    [[NSFileManager defaultManager] createDirectoryAtPath:dir
                              withIntermediateDirectories:YES
                                               attributes:@{NSFilePosixPermissions: @0700}
                                                    error:nil];
    if (![enc writeToFile:path options:NSDataWritingAtomic error:&jsonErr]) {
        if (error) *error = jsonErr.localizedDescription ?: @"Failed to write encrypted session file";
        return NO;
    }
    chmod(path.fileSystemRepresentation, 0600);
    if (outBackend) *outBackend = @"encrypted_file_mz";
    return YES;
}

- (NSDictionary *)loadSessionDictWithBackend:(NSString **)outBackend {
    if (outBackend) *outBackend = @"none";
    NSData *kcData = MCPMZLoadKeychainData(MCP_MZ_KEYCHAIN_ACCT_SESSION, NULL);
    if (kcData.length > 0) {
        NSDictionary *dict = [NSJSONSerialization JSONObjectWithData:kcData options:0 error:nil];
        if ([dict isKindOfClass:[NSDictionary class]] && [dict[@"password_token"] length] > 0) {
            if (outBackend) *outBackend = @"keychain_mz";
            return dict;
        }
    }

    NSString *path = MCPMZSessionFilePath();
    NSData *enc = [NSData dataWithContentsOfFile:path];
    if (enc.length > 0) {
        NSData *plain = MCPMZDecryptBlob(enc);
        if (plain.length > 0) {
            NSDictionary *dict = [NSJSONSerialization JSONObjectWithData:plain options:0 error:nil];
            if ([dict isKindOfClass:[NSDictionary class]] && [dict[@"password_token"] length] > 0) {
                if (outBackend) *outBackend = @"encrypted_file_mz";
                return dict;
            }
        }
    }
    return nil;
}

- (void)clearStoredSession {
    MCPMZDeleteKeychainData(MCP_MZ_KEYCHAIN_ACCT_SESSION);
    unlink(MCPMZSessionFilePath().fileSystemRepresentation);
    [_lock lock];
    if (_pending2FA) {
        [_pending2FA removeAllObjects];
        _pending2FA = nil;
    }
    [_lock unlock];
}

- (BOOL)hasStoredSession {
    return [self loadSessionDictWithBackend:NULL] != nil;
}

- (NSDictionary *)authStatus {
    NSString *backend = @"none";
    NSDictionary *sess = [self loadSessionDictWithBackend:&backend];
    [_lock lock];
    BOOL pendingValid = (_pending2FA != nil &&
                         [_pending2FA[@"expires_at"] doubleValue] > [[NSDate date] timeIntervalSince1970]);
    if (!pendingValid && _pending2FA) {
        [_pending2FA removeAllObjects];
        _pending2FA = nil;
    }
    [_lock unlock];

    if (!sess) {
        return @{
            @"authenticated": @NO,
            @"backend": @"none",
            @"needs_2fa": @(pendingValid),
            @"has_kbsync": @NO
        };
    }
    return @{
        @"authenticated": @YES,
        @"dsid": sess[@"dsid"] ?: @"",
        @"storefront": sess[@"storefront"] ?: @"143441-1,29",
        @"account_masked": MCPMZMaskAccount(sess[@"apple_id"] ?: @""),
        @"backend": backend,
        @"guid": sess[@"guid"] ?: @"",
        @"has_kbsync": @([sess[@"kbsync_b64"] isKindOfClass:[NSString class]] && [sess[@"kbsync_b64"] length] > 0),
        @"expires_at": sess[@"expires_at"] ?: @0,
        @"needs_2fa": @NO
    };
}

#pragma mark - Synchronous XML Plist HTTP Helper

- (NSDictionary *)postPlist:(NSDictionary *)body
                      toURL:(NSURL *)url
                    headers:(NSDictionary<NSString *, NSString *> *)headers
                    timeout:(NSTimeInterval)timeout
                outResponse:(NSHTTPURLResponse **)outResponse
                      error:(NSString **)error {
    if (error) *error = nil;
    if (outResponse) *outResponse = nil;
    NSError *plErr = nil;
    NSData *reqData = [NSPropertyListSerialization dataWithPropertyList:body
                                                                 format:NSPropertyListXMLFormat_v1_0
                                                                options:0
                                                                  error:&plErr];
    if (!reqData) {
        if (error) *error = plErr.localizedDescription ?: @"Failed to encode plist body";
        return nil;
    }

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = @"POST";
    req.HTTPBody = reqData;
    [req setValue:@"application/x-apple-plist" forHTTPHeaderField:@"Content-Type"];
    [req setValue:MCP_MZ_DEFAULT_UA forHTTPHeaderField:@"User-Agent"];
    [headers enumerateKeysAndObjectsUsingBlock:^(NSString *k, NSString *v, BOOL *stop) {
        if (k.length && v.length) [req setValue:v forHTTPHeaderField:k];
    }];

    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    cfg.timeoutIntervalForRequest = MAX(timeout, 5.0);
    cfg.timeoutIntervalForResource = MAX(timeout + 5.0, 10.0);
    NSURLSession *session = [NSURLSession sessionWithConfiguration:cfg];

    __block NSData *respData = nil;
    __block NSHTTPURLResponse *httpResp = nil;
    __block NSError *netErr = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    NSURLSessionDataTask *task = [session dataTaskWithRequest:req
                                            completionHandler:^(NSData *data, NSURLResponse *response, NSError *err) {
        respData = data;
        if ([response isKindOfClass:[NSHTTPURLResponse class]]) httpResp = (NSHTTPURLResponse *)response;
        netErr = err;
        dispatch_semaphore_signal(sem);
    }];
    [task resume];
    long waited = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)((timeout + 3.0) * NSEC_PER_SEC)));
    if (waited != 0) {
        [session invalidateAndCancel];
        if (error) *error = @"MZ request timed out";
        return nil;
    }
    [session finishTasksAndInvalidate];
    if (outResponse) *outResponse = httpResp;
    if (netErr) {
        if (error) *error = netErr.localizedDescription ?: @"MZ network error";
        return nil;
    }
    if (!respData.length) {
        if (error) *error = [NSString stringWithFormat:@"Empty MZ response (HTTP %ld)", (long)httpResp.statusCode];
        return nil;
    }
    id parsed = [NSPropertyListSerialization propertyListWithData:respData options:NSPropertyListImmutable format:NULL error:&plErr];
    if (![parsed isKindOfClass:[NSDictionary class]]) {
        parsed = [NSJSONSerialization JSONObjectWithData:respData options:0 error:NULL];
    }
    if (![parsed isKindOfClass:[NSDictionary class]]) {
        if (error) *error = plErr.localizedDescription ?: @"Unparseable MZ plist response";
        return nil;
    }
    return (NSDictionary *)parsed;
}

- (NSDictionary *)performAuthenticateWithAppleId:(NSString *)appleId
                                        password:(NSString *)password
                                         attempt:(NSString *)attempt
                                            guid:(NSString *)guid
                                           error:(NSString **)error {
    NSDictionary *body = @{
        @"appleId": appleId,
        @"password": password,
        @"attempt": attempt ?: @"1",
        @"createSession": @YES,
        @"guid": guid,
        @"rmp": @0,
        @"why": @"signIn"
    };

    NSArray<NSString *> *endpoints = @[
        [NSString stringWithFormat:@"%@?guid=%@", MCP_MZ_AUTH_URL_FAST, guid],
        [NSString stringWithFormat:@"%@?guid=%@", MCP_MZ_AUTH_URL_LEGACY, guid]
    ];

    NSDictionary *plist = nil;
    NSHTTPURLResponse *httpResp = nil;
    NSString *lastErr = nil;

    for (NSString *urlStr in endpoints) {
        NSURL *url = [NSURL URLWithString:urlStr];
        if (!url) continue;
        plist = [self postPlist:body toURL:url headers:@{@"Accept": @"*/*"} timeout:20.0 outResponse:&httpResp error:&lastErr];
        if (plist) break;
    }
    if (!plist) {
        if (error) *error = lastErr ?: @"Authentication failed";
        return nil;
    }

    NSString *failureType = [plist[@"failureType"] description] ?: @"";
    NSString *custMsg = [plist[@"customerMessage"] isKindOfClass:[NSString class]] ? plist[@"customerMessage"] : @"";
    NSString *dsid = plist[@"dsPersonId"] ? [plist[@"dsPersonId"] description] : @"";
    NSString *pwToken = [plist[@"passwordToken"] isKindOfClass:[NSString class]] ? plist[@"passwordToken"] : @"";

    BOOL needs2FA = ([custMsg containsString:@"Configurator_message"] ||
                     [custMsg.lowercaseString containsString:@"verification code"] ||
                     [custMsg.lowercaseString containsString:@"two-factor"]);
    if (needs2FA) {
        [_lock lock];
        _pending2FA = [@{
            @"apple_id": appleId,
            @"password": password,
            @"guid": guid,
            @"expires_at": @([[NSDate date] timeIntervalSince1970] + MCP_MZ_PENDING_2FA_TTL_SEC)
        } mutableCopy];
        [_lock unlock];
        return @{
            @"ok": @YES,
            @"authenticated": @NO,
            @"needs_2fa": @YES,
            @"account_masked": MCPMZMaskAccount(appleId),
            @"message": custMsg.length ? custMsg : @"Two-factor verification code required; call appstore_auth(action='verify_2fa', code='XXXXXX')."
        };
    }

    if (failureType.length > 0 || !pwToken.length || !dsid.length) {
        if (error) *error = custMsg.length ? custMsg : [NSString stringWithFormat:@"Apple auth rejected (failureType=%@)", failureType];
        return nil;
    }

    NSMutableDictionary *cookies = [NSMutableDictionary dictionary];
    if (httpResp && httpResp.URL) {
        NSArray<NSHTTPCookie *> *parsedCookies = [NSHTTPCookie cookiesWithResponseHeaderFields:httpResp.allHeaderFields forURL:httpResp.URL];
        for (NSHTTPCookie *c in parsedCookies) {
            if (c.name.length && c.value.length) cookies[c.name] = c.value;
        }
    }
    NSString *sf = [httpResp valueForHTTPHeaderField:@"X-Set-Apple-Store-Front"];
    if (!sf.length && [plist[@"storeFront"] isKindOfClass:[NSString class]]) sf = plist[@"storeFront"];
    if (!sf.length) sf = @"143441-1,29";

    NSMutableDictionary *session = [NSMutableDictionary dictionary];
    session[@"apple_id"] = appleId;
    session[@"dsid"] = dsid;
    session[@"password_token"] = pwToken;
    session[@"storefront"] = sf;
    session[@"cookies"] = cookies;
    session[@"guid"] = guid;
    session[@"authenticated_at"] = @([[NSDate date] timeIntervalSince1970]);
    session[@"expires_at"] = @([[NSDate date] timeIntervalSince1970] + 86400.0 * 7.0);

    NSString *backend = @"keychain_mz";
    NSString *saveErr = nil;
    if (![self saveSessionDict:session backend:&backend error:&saveErr]) {
        if (error) *error = saveErr ?: @"Failed to persist encrypted MZ session";
        return nil;
    }

    [_lock lock];
    if (_pending2FA) {
        [_pending2FA removeAllObjects];
        _pending2FA = nil;
    }
    [_lock unlock];

    return @{
        @"ok": @YES,
        @"authenticated": @YES,
        @"needs_2fa": @NO,
        @"dsid": dsid,
        @"storefront": sf,
        @"account_masked": MCPMZMaskAccount(appleId),
        @"backend": backend,
        @"expires_at": session[@"expires_at"]
    };
}

- (NSDictionary *)handleAuthActionWithArgs:(NSDictionary *)args error:(NSString **)error {
    if (error) *error = nil;
    NSString *action = [args[@"action"] isKindOfClass:[NSString class]] ? [args[@"action"] lowercaseString] : @"status";

    if ([action isEqualToString:@"status"]) {
        return [self authStatus];
    }
    if ([action isEqualToString:@"logout"]) {
        [self clearStoredSession];
        return @{@"ok": @YES, @"authenticated": @NO, @"backend": @"none", @"logged_out": @YES};
    }
    if ([action isEqualToString:@"login"]) {
        NSString *appleId = [args[@"apple_id"] isKindOfClass:[NSString class]] ? args[@"apple_id"] : nil;
        NSString *password = [args[@"password"] isKindOfClass:[NSString class]] ? args[@"password"] : nil;
        if (!appleId.length || !password.length) {
            if (error) *error = @"appstore_auth login requires apple_id and password";
            return nil;
        }
        NSString *kbsyncB64 = [args[@"kbsync_b64"] isKindOfClass:[NSString class]] ? args[@"kbsync_b64"] : nil;
        NSDictionary *res = [self performAuthenticateWithAppleId:appleId
                                                        password:password
                                                         attempt:@"1"
                                                            guid:MCPMZGenerateGUID()
                                                           error:error];
        if (res && [res[@"authenticated"] boolValue] && kbsyncB64.length > 0) {
            NSMutableDictionary *sess = [[self loadSessionDictWithBackend:NULL] mutableCopy];
            if (sess) {
                sess[@"kbsync_b64"] = kbsyncB64;
                [self saveSessionDict:sess backend:NULL error:nil];
            }
        }
        return res;
    }
    if ([action isEqualToString:@"verify_2fa"]) {
        NSString *code = [args[@"code"] isKindOfClass:[NSString class]]
            ? [args[@"code"] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] : nil;
        if (!code.length) {
            if (error) *error = @"appstore_auth verify_2fa requires code";
            return nil;
        }
        NSDictionary *pending = nil;
        [_lock lock];
        if (_pending2FA && [_pending2FA[@"expires_at"] doubleValue] > [[NSDate date] timeIntervalSince1970]) {
            pending = [_pending2FA copy];
        }
        [_lock unlock];

        NSString *appleId = [args[@"apple_id"] isKindOfClass:[NSString class]] ? args[@"apple_id"] : pending[@"apple_id"];
        NSString *password = [args[@"password"] isKindOfClass:[NSString class]] ? args[@"password"] : pending[@"password"];
        NSString *guid = [pending[@"guid"] isKindOfClass:[NSString class]] ? pending[@"guid"] : MCPMZGenerateGUID();
        if (!appleId.length || !password.length) {
            if (error) *error = @"No pending 2FA session in memory; pass apple_id + password or run login first";
            return nil;
        }
        @try {
            return [self performAuthenticateWithAppleId:appleId
                                               password:[password stringByAppendingString:code]
                                                attempt:@"2"
                                                   guid:guid
                                                  error:error];
        } @finally {
            [_lock lock];
            if (_pending2FA) {
                [_pending2FA removeAllObjects];
                _pending2FA = nil;
            }
            [_lock unlock];
        }
    }

    if (error) *error = [NSString stringWithFormat:@"Unsupported appstore_auth action '%@'", action];
    return nil;
}

#pragma mark - MZBuy / MZFinance Product License & Download

- (NSDictionary *)authHeadersForSession:(NSDictionary *)sess {
    NSMutableDictionary *hdrs = [NSMutableDictionary dictionary];
    if ([sess[@"dsid"] description].length) {
        hdrs[@"X-Dsid"] = [sess[@"dsid"] description];
        hdrs[@"iCloud-DSID"] = [sess[@"dsid"] description];
    }
    if ([sess[@"password_token"] isKindOfClass:[NSString class]]) {
        hdrs[@"X-Token"] = sess[@"password_token"];
    }
    if ([sess[@"storefront"] isKindOfClass:[NSString class]]) {
        hdrs[@"X-Apple-Store-Front"] = sess[@"storefront"];
    }
    NSDictionary *cookies = [sess[@"cookies"] isKindOfClass:[NSDictionary class]] ? sess[@"cookies"] : nil;
    if (cookies.count > 0) {
        NSMutableArray<NSString *> *pairs = [NSMutableArray array];
        [cookies enumerateKeysAndObjectsUsingBlock:^(NSString *k, NSString *v, BOOL *stop) {
            [pairs addObject:[NSString stringWithFormat:@"%@=%@", k, v]];
        }];
        hdrs[@"Cookie"] = [pairs componentsJoinedByString:@"; "];
    }
    return hdrs;
}

- (BOOL)acquireLicenseForAdamId:(uint64_t)adamId
                   extVersionId:(uint64_t)extVersionId
                          error:(NSString **)error {
    if (error) *error = nil;
    NSDictionary *sess = [self loadSessionDictWithBackend:NULL];
    if (!sess) {
        if (error) *error = @"No authenticated MZ session";
        return NO;
    }
    NSString *guid = [sess[@"guid"] isKindOfClass:[NSString class]] ? sess[@"guid"] : MCPMZGenerateGUID();
    NSMutableDictionary *body = [@{
        @"appExtVrsId": extVersionId > 0 ? [NSString stringWithFormat:@"%llu", extVersionId] : @"0",
        @"buyAndCancel": @"false",
        @"guid": guid,
        @"hasAskedToFulfillPreorder": @"true",
        @"price": @"0",
        @"pricingParameters": @"STDQ",
        @"productType": @"C",
        @"salableAdamId": [NSString stringWithFormat:@"%llu", adamId]
    } mutableCopy];
    NSString *kbsyncB64 = [sess[@"kbsync_b64"] isKindOfClass:[NSString class]] ? sess[@"kbsync_b64"] : nil;
    if (kbsyncB64.length > 0) {
        NSData *kbsync = [[NSData alloc] initWithBase64EncodedString:kbsyncB64 options:0];
        if (kbsync.length > 0) body[@"kbsync"] = kbsync;
    }

    NSDictionary *resp = [self postPlist:body
                                   toURL:[NSURL URLWithString:MCP_MZ_BUY_URL]
                                 headers:[self authHeadersForSession:sess]
                                 timeout:20.0
                             outResponse:NULL
                                   error:error];
    if (!resp) return NO;
    NSString *failureType = [resp[@"failureType"] description] ?: @"";
    if (failureType.length > 0) {
        NSString *msg = [resp[@"customerMessage"] isKindOfClass:[NSString class]] ? resp[@"customerMessage"] : nil;
        if (error) *error = msg ?: [NSString stringWithFormat:@"buyProduct rejected (failureType=%@)", failureType];
        return NO;
    }
    return YES;
}

- (NSDictionary *)fetchDownloadProductForAdamId:(uint64_t)adamId
                                   extVersionId:(uint64_t)extVersionId
                                          error:(NSString **)error {
    if (error) *error = nil;
    NSDictionary *sess = [self loadSessionDictWithBackend:NULL];
    if (!sess) {
        if (error) *error = @"No authenticated MZ session; call appstore_auth(action='login') first";
        return nil;
    }
    NSString *guid = [sess[@"guid"] isKindOfClass:[NSString class]] ? sess[@"guid"] : MCPMZGenerateGUID();
    NSURL *url = [NSURL URLWithString:[NSString stringWithFormat:@"%@?guid=%@", MCP_MZ_DOWNLOAD_URL, guid]];
    NSMutableDictionary *body = [@{
        @"creditDisplay": @"",
        @"guid": guid,
        @"salableAdamId": [NSString stringWithFormat:@"%llu", adamId]
    } mutableCopy];
    if (extVersionId > 0) {
        body[@"externalVersionId"] = [NSString stringWithFormat:@"%llu", extVersionId];
    }

    NSDictionary *resp = [self postPlist:body
                                   toURL:url
                                 headers:[self authHeadersForSession:sess]
                                 timeout:25.0
                             outResponse:NULL
                                   error:error];
    if (!resp) return nil;

    NSString *failureType = [resp[@"failureType"] description] ?: @"";
    NSString *custMsg = [resp[@"customerMessage"] isKindOfClass:[NSString class]] ? resp[@"customerMessage"] : @"";
    BOOL missingLicense = [failureType isEqualToString:@"5002"] ||
                          [failureType isEqualToString:@"9610"] ||
                          [custMsg.lowercaseString containsString:@"license"];
    if (missingLicense) {
        NSString *buyErr = nil;
        if ([self acquireLicenseForAdamId:adamId extVersionId:extVersionId error:&buyErr]) {
            resp = [self postPlist:body toURL:url headers:[self authHeadersForSession:sess] timeout:25.0 outResponse:NULL error:error];
            if (!resp) return nil;
            failureType = [resp[@"failureType"] description] ?: @"";
            custMsg = [resp[@"customerMessage"] isKindOfClass:[NSString class]] ? resp[@"customerMessage"] : @"";
        } else {
            if (error) *error = buyErr ?: @"License missing and buyProduct failed (kbsync may be required)";
            return nil;
        }
    }

    if (failureType.length > 0) {
        if (error) *error = custMsg.length ? custMsg : [NSString stringWithFormat:@"volumeStoreDownloadProduct rejected (failureType=%@)", failureType];
        return nil;
    }

    NSArray *songList = [resp[@"songList"] isKindOfClass:[NSArray class]] ? resp[@"songList"] : nil;
    NSDictionary *item = [songList.firstObject isKindOfClass:[NSDictionary class]] ? songList.firstObject : nil;
    if (!item || ![item[@"URL"] isKindOfClass:[NSString class]]) {
        if (error) *error = @"MZ download response missing songList[0].URL";
        return nil;
    }
    return item;
}

#pragma mark - Resumable NSURLSession IPA Download

- (void)URLSession:(NSURLSession *)session
      downloadTask:(NSURLSessionDownloadTask *)downloadTask
      didWriteData:(int64_t)bytesWritten
 totalBytesWritten:(int64_t)totalBytesWritten
totalBytesExpectedToWrite:(int64_t)totalBytesExpectedToWrite {
    (void)session; (void)downloadTask; (void)bytesWritten;
    MCPMZProgressHandler cb = self.activeProgress;
    if (!cb) return;
    uint64_t done = self.activeDownloadResumeOffset + (uint64_t)MAX(totalBytesWritten, 0);
    uint64_t total = (totalBytesExpectedToWrite > 0)
        ? (self.activeDownloadResumeOffset + (uint64_t)totalBytesExpectedToWrite) : 0;
    double pct = (total > 0) ? MIN(100.0, ((double)done * 100.0) / (double)total) : 0.0;
    cb(@"downloading", pct, done, total);
}

- (void)URLSession:(NSURLSession *)session
      downloadTask:(NSURLSessionDownloadTask *)downloadTask
didFinishDownloadingToURL:(NSURL *)location {
    (void)session; (void)downloadTask;
    if (location) {
        NSString *staging = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"mz-%@.tmp", NSUUID.UUID.UUIDString]];
        NSURL *dst = [NSURL fileURLWithPath:staging];
        if ([[NSFileManager defaultManager] moveItemAtURL:location toURL:dst error:nil]) {
            self.activeDownloadTempURL = dst;
        }
    }
}

- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didCompleteWithError:(NSError *)error {
    (void)session; (void)task;
    self.activeDownloadError = error;
    if (self.activeDownloadSem) dispatch_semaphore_signal(self.activeDownloadSem);
}

- (BOOL)downloadFileResumableFromURL:(NSURL *)url
                              toPath:(NSString *)destPath
                            progress:(MCPMZProgressHandler)progress
                               error:(NSString **)error {
    if (error) *error = nil;
    NSString *partPath = [destPath stringByAppendingString:@".part"];
    NSFileManager *fm = [NSFileManager defaultManager];
    [fm createDirectoryAtPath:[destPath stringByDeletingLastPathComponent] withIntermediateDirectories:YES attributes:nil error:nil];

    uint64_t existingBytes = 0;
    NSDictionary *attrs = [fm attributesOfItemAtPath:partPath error:nil];
    if (attrs && [attrs[NSFileSize] unsignedLongLongValue] > 0) {
        existingBytes = [attrs[NSFileSize] unsignedLongLongValue];
    }

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    [req setValue:MCP_MZ_DEFAULT_UA forHTTPHeaderField:@"User-Agent"];
    if (existingBytes > 0) {
        [req setValue:[NSString stringWithFormat:@"bytes=%llu-", existingBytes] forHTTPHeaderField:@"Range"];
    }

    self.activeProgress = progress;
    self.activeDownloadError = nil;
    self.activeDownloadTempURL = nil;
    self.activeDownloadResumeOffset = existingBytes;
    self.activeDownloadSem = dispatch_semaphore_create(0);

    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    cfg.timeoutIntervalForRequest = 30.0;
    cfg.timeoutIntervalForResource = 600.0;
    NSURLSession *session = [NSURLSession sessionWithConfiguration:cfg delegate:self delegateQueue:nil];
    NSURLSessionDownloadTask *task = [session downloadTaskWithRequest:req];
    [task resume];

    long waited = dispatch_semaphore_wait(self.activeDownloadSem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(605.0 * NSEC_PER_SEC)));
    [session finishTasksAndInvalidate];

    if (waited != 0) {
        [session invalidateAndCancel];
        if (error) *error = @"IPA download timed out";
        return NO;
    }

    NSHTTPURLResponse *httpResp = [task.response isKindOfClass:[NSHTTPURLResponse class]] ? (NSHTTPURLResponse *)task.response : nil;
    if (self.activeDownloadError || !self.activeDownloadTempURL) {
        if (error) *error = self.activeDownloadError.localizedDescription ?: @"IPA download failed";
        return NO;
    }
    if (httpResp && httpResp.statusCode == 206 && existingBytes > 0) {
        NSFileHandle *dstFH = [NSFileHandle fileHandleForWritingAtPath:partPath];
        NSFileHandle *srcFH = [NSFileHandle fileHandleForReadingFromURL:self.activeDownloadTempURL error:nil];
        if (dstFH && srcFH) {
            [dstFH seekToEndOfFile];
            NSData *chunk = nil;
            while ((chunk = [srcFH readDataOfLength:262144]).length > 0) {
                [dstFH writeData:chunk];
            }
            [dstFH closeFile];
            [srcFH closeFile];
            [fm removeItemAtURL:self.activeDownloadTempURL error:nil];
        } else {
            if (error) *error = @"Failed to append resumed IPA chunk";
            return NO;
        }
    } else {
        if (httpResp && (httpResp.statusCode < 200 || httpResp.statusCode >= 300)) {
            [fm removeItemAtURL:self.activeDownloadTempURL error:nil];
            if (error) *error = [NSString stringWithFormat:@"CDN HTTP status %ld", (long)httpResp.statusCode];
            return NO;
        }
        [fm removeItemAtPath:partPath error:nil];
        NSError *mvErr = nil;
        if (![fm moveItemAtURL:self.activeDownloadTempURL toURL:[NSURL fileURLWithPath:partPath] error:&mvErr]) {
            if (error) *error = mvErr.localizedDescription ?: @"Failed to move downloaded IPA";
            return NO;
        }
    }

    [fm removeItemAtPath:destPath error:nil];
    NSError *finErr = nil;
    if (![fm moveItemAtPath:partPath toPath:destPath error:&finErr]) {
        if (error) *error = finErr.localizedDescription ?: @"Failed to finalize IPA";
        return NO;
    }
    return YES;
}

#pragma mark - In-Place PKZIP SINF + iTunesMetadata.plist Injector

+ (BOOL)injectSinfs:(NSArray<NSDictionary *> *)sinfs
        andMetadata:(NSDictionary *)metadata
            appleId:(NSString *)appleId
        intoIPAPath:(NSString *)ipaPath
      sinfsInjected:(NSUInteger *)outSinfsInjected
              error:(NSString **)error {
    if (error) *error = nil;
    if (outSinfsInjected) *outSinfsInjected = 0;

    NSError *ioErr = nil;
    NSData *zipData = [NSData dataWithContentsOfFile:ipaPath options:NSDataReadingMappedIfSafe error:&ioErr];
    if (!zipData || zipData.length < 22) {
        if (error) *error = ioErr.localizedDescription ?: @"Invalid IPA archive";
        return NO;
    }
    const uint8_t *bytes = (const uint8_t *)zipData.bytes;
    NSUInteger len = zipData.length;

    // Locate EOCD signature (0x06054B50) scanning backwards within max comment length
    NSUInteger minScan = (len > 65557) ? (len - 65557) : 0;
    NSUInteger eocdPos = NSNotFound;
    for (NSUInteger pos = len - 22; ; pos--) {
        if (MCPZipU32(bytes + pos) == 0x06054B50U) {
            eocdPos = pos;
            break;
        }
        if (pos == minScan) break;
    }
    if (eocdPos == NSNotFound) {
        if (error) *error = @"ZIP EOCD not found in IPA";
        return NO;
    }
    uint16_t entryCount = MCPZipU16(bytes + eocdPos + 10);
    uint32_t cdSize = MCPZipU32(bytes + eocdPos + 12);
    uint32_t cdOffset = MCPZipU32(bytes + eocdPos + 16);
    if (cdOffset == 0xFFFFFFFFU || cdSize == 0xFFFFFFFFU || (uint64_t)cdOffset + (uint64_t)cdSize > len) {
        if (error) *error = @"Unsupported ZIP64 or truncated central directory";
        return NO;
    }

    // Parse central directory entries and locate Manifest.plist + app root
    NSMutableArray<MCPZipEntryObj *> *entries = [NSMutableArray arrayWithCapacity:entryCount];
    NSString *appPrefix = nil;
    NSData *manifestData = nil;
    NSUInteger cur = cdOffset;
    for (uint16_t i = 0; i < entryCount && cur + 46 <= len; i++) {
        if (MCPZipU32(bytes + cur) != 0x02014B50U) break;
        MCPZipEntryObj *e = [MCPZipEntryObj new];
        e.versionMade = MCPZipU16(bytes + cur + 4);
        e.versionNeeded = MCPZipU16(bytes + cur + 6);
        e.flags = MCPZipU16(bytes + cur + 8);
        e.method = MCPZipU16(bytes + cur + 10);
        e.modTime = MCPZipU16(bytes + cur + 12);
        e.modDate = MCPZipU16(bytes + cur + 14);
        e.crc = MCPZipU32(bytes + cur + 16);
        e.compSize = MCPZipU32(bytes + cur + 20);
        e.uncompSize = MCPZipU32(bytes + cur + 24);
        uint16_t nameLen = MCPZipU16(bytes + cur + 28);
        uint16_t extraLen = MCPZipU16(bytes + cur + 30);
        uint16_t commentLen = MCPZipU16(bytes + cur + 32);
        e.extAttrs = MCPZipU32(bytes + cur + 38);
        e.localHeaderOffset = MCPZipU32(bytes + cur + 42);
        if (cur + 46 + nameLen > len) break;
        e.name = [[NSString alloc] initWithBytes:(bytes + cur + 46) length:nameLen encoding:NSUTF8StringEncoding] ?: @"";
        cur += 46 + nameLen + extraLen + commentLen;

        if ((uint64_t)e.localHeaderOffset + 30 <= len && MCPZipU32(bytes + e.localHeaderOffset) == 0x04034B50U) {
            uint16_t lNameLen = MCPZipU16(bytes + e.localHeaderOffset + 26);
            uint16_t lExtraLen = MCPZipU16(bytes + e.localHeaderOffset + 28);
            e.dataOffset = e.localHeaderOffset + 30 + lNameLen + lExtraLen;
        }
        if ([e.name hasPrefix:@"Payload/"] && [e.name containsString:@".app/"]) {
            if (!appPrefix) {
                NSRange r = [e.name rangeOfString:@".app/"];
                appPrefix = [e.name substringToIndex:(r.location + r.length)];
            }
            if ([e.name hasSuffix:@"/SC_Info/Manifest.plist"] && (uint64_t)e.dataOffset + e.compSize <= len) {
                manifestData = MCPZipInflateEntry(bytes + e.dataOffset, e.compSize, e.method, e.uncompSize);
            }
        }
        [entries addObject:e];
    }

    // Build replacement payload map: entryPath -> NSData
    NSMutableDictionary<NSString *, NSData *> *injections = [NSMutableDictionary dictionary];
    NSArray<NSString *> *sinfPaths = nil;
    if (manifestData.length > 0) {
        NSDictionary *manifest = [NSPropertyListSerialization propertyListWithData:manifestData options:NSPropertyListImmutable format:NULL error:nil];
        if ([manifest isKindOfClass:[NSDictionary class]] && [manifest[@"SinfPaths"] isKindOfClass:[NSArray class]]) {
            sinfPaths = manifest[@"SinfPaths"];
        }
    }

    NSUInteger injectedCount = 0;
    if (sinfs.count > 0 && appPrefix.length > 0) {
        for (NSUInteger i = 0; i < sinfs.count; i++) {
            NSDictionary *s = sinfs[i];
            if (![s isKindOfClass:[NSDictionary class]]) continue;
            id rawSinf = s[@"sinf"];
            NSData *sinfData = [rawSinf isKindOfClass:[NSData class]] ? rawSinf :
                               ([rawSinf isKindOfClass:[NSString class]] ? [[NSData alloc] initWithBase64EncodedString:rawSinf options:0] : nil);
            if (!sinfData.length) continue;

            NSString *relPath = (sinfPaths && i < sinfPaths.count && [sinfPaths[i] isKindOfClass:[NSString class]])
                ? sinfPaths[i]
                : [NSString stringWithFormat:@"SC_Info/sinf_%lu.sinf", (unsigned long)i];
            NSString *zipPath = [appPrefix stringByAppendingString:relPath];
            injections[zipPath] = sinfData;
            injectedCount++;
        }
    }

    if (metadata.count > 0) {
        NSMutableDictionary *meta = [metadata mutableCopy];
        if (appleId.length > 0) {
            if (!meta[@"apple-id"]) meta[@"apple-id"] = appleId;
            if (!meta[@"userName"]) meta[@"userName"] = appleId;
        }
        NSData *metaPlist = [NSPropertyListSerialization dataWithPropertyList:meta
                                                                       format:NSPropertyListXMLFormat_v1_0
                                                                      options:0
                                                                        error:nil];
        if (metaPlist.length > 0) {
            injections[@"iTunesMetadata.plist"] = metaPlist;
        }
    }

    if (injections.count == 0) {
        if (outSinfsInjected) *outSinfsInjected = 0;
        return YES;
    }

    NSString *tmpPath = [ipaPath stringByAppendingString:@".inject.tmp"];
    [[NSFileManager defaultManager] createFileAtPath:tmpPath contents:nil attributes:nil];
    NSFileHandle *outFH = [NSFileHandle fileHandleForWritingAtPath:tmpPath];
    if (!outFH) {
        if (error) *error = @"Failed to create temporary IPA for SINF injection";
        return NO;
    }

    uint64_t outOffset = 0;
    uint16_t outCount = 0;
    NSMutableData *cdBuf = [NSMutableData data];
    NSMutableSet<NSString *> *writtenInjections = [NSMutableSet set];

    for (MCPZipEntryObj *e in entries) {
        @autoreleasepool {
            NSData *replacement = injections[e.name];
            if (replacement) {
                [writtenInjections addObject:e.name];
                MCPZipAppendStoredOrDeflated(outFH, &outOffset, cdBuf, &outCount, e.name,
                                             replacement, YES, 0, 0, 0, e.modTime, e.modDate, e.extAttrs);
                continue;
            }
            if ((uint64_t)e.dataOffset + e.compSize > len) continue;
            NSData *rawComp = [NSData dataWithBytesNoCopy:(void *)(bytes + e.dataOffset) length:e.compSize freeWhenDone:NO];
            MCPZipAppendStoredOrDeflated(outFH, &outOffset, cdBuf, &outCount, e.name,
                                         rawComp, NO, e.method, e.crc, e.uncompSize, e.modTime, e.modDate, e.extAttrs);
        }
    }

    // Append new entries (e.g. SC_Info/*.sinf and iTunesMetadata.plist)
    for (NSString *name in injections) {
        if ([writtenInjections containsObject:name]) continue;
        NSData *data = injections[name];
        MCPZipAppendStoredOrDeflated(outFH, &outOffset, cdBuf, &outCount, name,
                                     data, YES, 0, 0, 0, 0, 0, 0100644U << 16);
    }

    uint32_t finalCDStart = (uint32_t)outOffset;
    [outFH writeData:cdBuf];

    NSMutableData *eocd = [NSMutableData dataWithCapacity:22];
    MCPZipWriteU32(eocd, 0x06054B50U);
    MCPZipWriteU16(eocd, 0);
    MCPZipWriteU16(eocd, 0);
    MCPZipWriteU16(eocd, outCount);
    MCPZipWriteU16(eocd, outCount);
    MCPZipWriteU32(eocd, (uint32_t)cdBuf.length);
    MCPZipWriteU32(eocd, finalCDStart);
    MCPZipWriteU16(eocd, 0);
    [outFH writeData:eocd];
    [outFH closeFile];

    if (rename(tmpPath.fileSystemRepresentation, ipaPath.fileSystemRepresentation) != 0) {
        unlink(tmpPath.fileSystemRepresentation);
        if (error) *error = @"Failed to atomically replace IPA after SINF injection";
        return NO;
    }
    if (outSinfsInjected) *outSinfsInjected = injectedCount;
    return YES;
}

#pragma mark - Orchestrated Download & Optional Host ipatool Hook

- (NSString *)sha256ForFileAtPath:(NSString *)path {
    int fd = open(path.fileSystemRepresentation, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return @"";
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    uint8_t buf[65536];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        CC_SHA256_Update(&ctx, buf, (CC_LONG)n);
    }
    close(fd);
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(digest, &ctx);
    return MCPMZHexString(digest, sizeof(digest));
}

- (NSDictionary *)downloadViaHostIpatoolBridge:(NSString *)bridgeURLStr
                                       adamId:(uint64_t)adamId
                                     bundleId:(NSString *)bundleId
                                 extVersionId:(uint64_t)extVersionId
                                      country:(NSString *)country
                                        error:(NSString **)error {
    NSURL *url = [NSURL URLWithString:bridgeURLStr.length ? bridgeURLStr : MCP_MZ_DEFAULT_HOST_IPATOOL];
    if (!url) {
        if (error) *error = @"Invalid host_ipatool_url";
        return nil;
    }
    NSMutableDictionary *body = [NSMutableDictionary dictionary];
    if (adamId > 0) body[@"adam_id"] = @(adamId);
    if (bundleId.length) body[@"bundle_id"] = bundleId;
    if (extVersionId > 0) body[@"external_version_id"] = @(extVersionId);
    if (country.length) body[@"country"] = country;

    NSData *jsonBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = @"POST";
    req.HTTPBody = jsonBody;
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];

    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    cfg.timeoutIntervalForRequest = 180.0;
    NSURLSession *session = [NSURLSession sessionWithConfiguration:cfg];

    __block NSData *respData = nil;
    __block NSError *netErr = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    [[session dataTaskWithRequest:req completionHandler:^(NSData *data, __unused NSURLResponse *r, NSError *err) {
        respData = data;
        netErr = err;
        dispatch_semaphore_signal(sem);
    }] resume];
    long waited = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(185.0 * NSEC_PER_SEC)));
    [session finishTasksAndInvalidate];

    if (waited != 0 || netErr || !respData.length) {
        if (error) *error = netErr.localizedDescription ?: @"Host ipatool bridge unreachable or timed out";
        return nil;
    }
    NSDictionary *resp = [NSJSONSerialization JSONObjectWithData:respData options:0 error:nil];
    if (![resp isKindOfClass:[NSDictionary class]] || ![resp[@"device_path"] isKindOfClass:[NSString class]]) {
        if (error) *error = [resp[@"error"] isKindOfClass:[NSString class]] ? resp[@"error"] : @"Malformed host ipatool response";
        return nil;
    }
    NSString *devicePath = resp[@"device_path"];
    if (![[NSFileManager defaultManager] fileExistsAtPath:devicePath]) {
        if (error) *error = @"Host ipatool returned device_path that does not exist";
        return nil;
    }
    return @{
        @"ipa_path": devicePath,
        @"sha256": resp[@"sha256"] ?: [self sha256ForFileAtPath:devicePath],
        @"size": resp[@"size"] ?: @0,
        @"source": @"host_ipatool",
        @"ext_vrs_id": @(extVersionId)
    };
}

- (NSDictionary *)downloadAndPrepareIPAForAdamId:(uint64_t)adamId
                                        bundleId:(NSString *)bundleId
                                    extVersionId:(uint64_t)extVersionId
                                         country:(NSString *)country
                                  useHostIpatool:(BOOL)useHostIpatool
                                   hostBridgeURL:(NSString *)hostBridgeURL
                                        progress:(MCPMZProgressHandler)progress
                                           error:(NSString **)error {
    if (error) *error = nil;
    if (useHostIpatool) {
        NSString *envBridge = [[NSProcessInfo processInfo] environment][@"IOS_MCP_HOST_IPATOOL_URL"];
        NSString *urlStr = hostBridgeURL.length ? hostBridgeURL : envBridge;
        return [self downloadViaHostIpatoolBridge:urlStr
                                           adamId:adamId
                                         bundleId:bundleId
                                     extVersionId:extVersionId
                                          country:country
                                            error:error];
    }

    if (adamId == 0) {
        if (error) *error = @"adam_id is required for direct MZ IPA download";
        return nil;
    }
    NSDictionary *sess = [self loadSessionDictWithBackend:NULL];
    if (!sess) {
        if (error) *error = @"No authenticated MZ session; call appstore_auth(action='login') or set use_host_ipatool=true";
        return nil;
    }

    if (progress) progress(@"acquiring_license", 0.0, 0, 0);
    NSDictionary *item = [self fetchDownloadProductForAdamId:adamId extVersionId:extVersionId error:error];
    if (!item) return nil;

    NSString *cdnURLStr = item[@"URL"];
    NSURL *cdnURL = [NSURL URLWithString:cdnURLStr];
    if (!cdnURL) {
        if (error) *error = @"Invalid CDN URL returned by MZFinance";
        return nil;
    }

    NSString *cacheDir = MCPResolvedJailbreakPath(MCP_MZ_IPA_CACHE_REL);
    [[NSFileManager defaultManager] createDirectoryAtPath:cacheDir withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *ipaPath = [cacheDir stringByAppendingPathComponent:[NSString stringWithFormat:@"%llu-%llu.ipa", adamId, extVersionId]];

    if (![self downloadFileResumableFromURL:cdnURL toPath:ipaPath progress:progress error:error]) {
        return nil;
    }

    if (progress) progress(@"injecting_sinf", 95.0, 0, 0);
    NSArray *sinfs = [item[@"sinfs"] isKindOfClass:[NSArray class]] ? item[@"sinfs"] : @[];
    NSDictionary *metadata = [item[@"metadata"] isKindOfClass:[NSDictionary class]] ? item[@"metadata"] : @{};
    NSUInteger sinfsInjected = 0;
    if (![MCPMZClient injectSinfs:sinfs
                      andMetadata:metadata
                          appleId:sess[@"apple_id"]
                      intoIPAPath:ipaPath
                    sinfsInjected:&sinfsInjected
                            error:error]) {
        return nil;
    }

    NSDictionary *attrs = [[NSFileManager defaultManager] attributesOfItemAtPath:ipaPath error:nil];
    uint64_t finalExt = extVersionId;
    if (finalExt == 0 && [metadata[@"softwareVersionExternalIdentifier"] respondsToSelector:@selector(unsignedLongLongValue)]) {
        finalExt = [metadata[@"softwareVersionExternalIdentifier"] unsignedLongLongValue];
    }
    return @{
        @"ipa_path": ipaPath,
        @"sha256": [self sha256ForFileAtPath:ipaPath],
        @"size": attrs[NSFileSize] ?: @0,
        @"source": @"mz_direct",
        @"ext_vrs_id": @(finalExt),
        @"sinfs_injected": @(sinfsInjected),
        @"metadata_written": @(metadata.count > 0)
    };
}

@end
