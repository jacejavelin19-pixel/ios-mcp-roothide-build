#import "MCPAppSnapshot.h"
#import "../MCPTime.h"
#import "../../AppManager.h"
#import <CommonCrypto/CommonDigest.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

typedef int (*MCPClonefileFunc)(const char *src, const char *dst, uint32_t flags);

#ifndef CLONE_NOFOLLOW
#define CLONE_NOFOLLOW 0x0001
#endif

static NSString * const kMCPSnapshotRootDir = @"/var/mobile/Library/ios-mcp/snapshots";
static const uid_t kMCPMobileUID = 501;
static const gid_t kMCPMobileGID = 501;
static const uint64_t kMCPDefaultHashSingleFileLimit = 1024ULL * 1024ULL;        // 1 MB
static const uint64_t kMCPDefaultHashTotalBudget     = 16ULL * 1024ULL * 1024ULL; // 16 MB
static const uint64_t kMCPForcedHashSingleFileLimit  = 16ULL * 1024ULL * 1024ULL; // 16 MB
static const uint64_t kMCPForcedHashTotalBudget      = 128ULL * 1024ULL * 1024ULL; // 128 MB
static const NSUInteger kMCPMaxWalkEntries = 50000;
static const NSUInteger kMCPMaxCopyDepth = 64;

static MCPClonefileFunc MCPResolveClonefile(void) {
    static MCPClonefileFunc fn = NULL;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        fn = (MCPClonefileFunc)dlsym(RTLD_DEFAULT, "clonefile");
    });
    return fn;
}

static BOOL MCPSnapshotBoolArg(id raw, BOOL fallback) {
    if (!raw || raw == NSNull.null) return fallback;
    if ([raw respondsToSelector:@selector(boolValue)]) return [raw boolValue];
    return fallback;
}

static NSString *MCPSnapshotCleanString(id value) {
    if (![value isKindOfClass:[NSString class]]) return @"";
    return [(NSString *)value stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
}

static BOOL MCPSnapshotIsValidIdentifier(NSString *ident, NSUInteger maxLen) {
    if (![ident isKindOfClass:[NSString class]] || ident.length == 0 || ident.length > maxLen) return NO;
    if ([ident hasPrefix:@"."] || [ident containsString:@".."]) return NO;
    NSCharacterSet *allowed = [NSCharacterSet characterSetWithCharactersInString:
                               @"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"];
    return [ident rangeOfCharacterFromSet:allowed.invertedSet].location == NSNotFound;
}

static NSString *MCPSnapshotSafeBundleKey(NSString *bundleId) {
    if (!MCPSnapshotIsValidIdentifier(bundleId, 128)) return nil;
    return bundleId;
}

static NSString *MCPSnapshotRealPath(NSString *path) {
    if (!path.length) return nil;
    char resolved[PATH_MAX];
    if (!realpath(path.fileSystemRepresentation, resolved)) return nil;
    return [NSString stringWithUTF8String:resolved];
}

static BOOL MCPSnapshotIsDirectoryNoFollow(NSString *path) {
    if (!path.length) return NO;
    struct stat st;
    return (lstat(path.fileSystemRepresentation, &st) == 0 && S_ISDIR(st.st_mode));
}

static BOOL MCPSnapshotIsAllowedContainerPath(NSString *rawPath, BOOL isGroupContainer, NSString * _Nullable *outCanonical) {
    NSString *canonical = MCPSnapshotRealPath(rawPath);
    if (!canonical.length || !MCPSnapshotIsDirectoryNoFollow(canonical)) return NO;

    NSArray<NSString *> *dataPrefixes = @[
        @"/var/mobile/Containers/Data/Application/",
        @"/private/var/mobile/Containers/Data/Application/"
    ];
    NSArray<NSString *> *groupPrefixes = @[
        @"/var/mobile/Containers/Shared/AppGroup/",
        @"/private/var/mobile/Containers/Shared/AppGroup/"
    ];
    NSArray<NSString *> *prefixes = isGroupContainer ? groupPrefixes : dataPrefixes;

    BOOL prefixOK = NO;
    for (NSString *prefix in prefixes) {
        if ([canonical hasPrefix:prefix] && canonical.length > prefix.length) {
            NSString *rest = [canonical substringFromIndex:prefix.length];
            // Must be at least a UUID directory component, never the root Containers folder itself.
            if (rest.length >= 8 && ![rest isEqualToString:@"."]) {
                prefixOK = YES;
                break;
            }
        }
    }
    if (!prefixOK) return NO;

    // Extra belt-and-suspenders guard against system roots.
    for (NSString *blocked in @[@"/", @"/System", @"/usr", @"/bin", @"/sbin", @"/Library", @"/private", @"/var", @"/var/mobile", @"/var/jb"]) {
        if ([canonical isEqualToString:blocked]) return NO;
    }
    if (outCanonical) *outCanonical = canonical;
    return YES;
}

static NSString *MCPSnapshotISO8601(NSTimeInterval unixTS) {
    static NSDateFormatter *fmt = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        fmt = [[NSDateFormatter alloc] init];
        fmt.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
        fmt.timeZone = [NSTimeZone timeZoneWithAbbreviation:@"UTC"];
        fmt.dateFormat = @"yyyy-MM-dd'T'HH:mm:ss'Z'";
    });
    @synchronized (fmt) {
        return [fmt stringFromDate:[NSDate dateWithTimeIntervalSince1970:unixTS]] ?: @"";
    }
}

static NSString *MCPSnapshotSHA256File(const char *path) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return nil;
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    uint8_t buf[32768];
    BOOL ok = YES;
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { ok = NO; break; }
        if (n == 0) break;
        CC_SHA256_Update(&ctx, buf, (CC_LONG)n);
    }
    close(fd);
    if (!ok) return nil;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(digest, &ctx);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    return hex;
}

static BOOL MCPSnapshotCopyFileNoFollow(const char *src, const char *dst, mode_t mode) {
    int inFD = open(src, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (inFD < 0) return NO;
    int outFD = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode & 07777);
    if (outFD < 0) {
        close(inFD);
        return NO;
    }
    uint8_t buf[65536];
    BOOL ok = YES;
    for (;;) {
        ssize_t r = read(inFD, buf, sizeof(buf));
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) { ok = NO; break; }
        if (r == 0) break;
        ssize_t written = 0;
        while (written < r) {
            ssize_t w = write(outFD, buf + written, (size_t)(r - written));
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) { ok = NO; break; }
            written += w;
        }
        if (!ok) break;
    }
    close(inFD);
    close(outFD);
    if (!ok) unlink(dst);
    return ok;
}

static BOOL MCPSnapshotRecursiveCopy(const char *src, const char *dst, NSUInteger depth) {
    if (!src || !dst || depth > kMCPMaxCopyDepth) return NO;
    struct stat st;
    if (lstat(src, &st) != 0) return NO;

    if (S_ISLNK(st.st_mode)) {
        char linkBuf[PATH_MAX + 1];
        ssize_t len = readlink(src, linkBuf, PATH_MAX);
        if (len < 0) return NO;
        linkBuf[len] = '\0';
        return (symlink(linkBuf, dst) == 0);
    }
    if (S_ISREG(st.st_mode)) {
        return MCPSnapshotCopyFileNoFollow(src, dst, st.st_mode);
    }
    if (!S_ISDIR(st.st_mode)) {
        // Skip FIFOs, sockets, and device nodes inside app containers cleanly.
        return YES;
    }

    if (mkdir(dst, (st.st_mode & 07777) | 0700) != 0) return NO;
    DIR *dir = opendir(src);
    if (!dir) return NO;
    BOOL ok = YES;
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        char childSrc[PATH_MAX];
        char childDst[PATH_MAX];
        int ns = snprintf(childSrc, sizeof(childSrc), "%s/%s", src, ent->d_name);
        int nd = snprintf(childDst, sizeof(childDst), "%s/%s", dst, ent->d_name);
        if (ns < 0 || ns >= (int)sizeof(childSrc) || nd < 0 || nd >= (int)sizeof(childDst)) {
            ok = NO;
            break;
        }
        if (!MCPSnapshotRecursiveCopy(childSrc, childDst, depth + 1)) {
            ok = NO;
            break;
        }
    }
    closedir(dir);
    chmod(dst, st.st_mode & 07777);
    return ok;
}

static BOOL MCPSnapshotCloneOrCopyTree(const char *src,
                                       const char *dst,
                                       BOOL *outUsedClonefile,
                                       NSString * _Nullable *outError) {
    MCPClonefileFunc cloneFn = MCPResolveClonefile();
    if (cloneFn) {
        if (cloneFn(src, dst, CLONE_NOFOLLOW) == 0) {
            if (outUsedClonefile) *outUsedClonefile = YES;
            return YES;
        }
        int err = errno;
        if (err != EXDEV && err != ENOTSUP && err != EINVAL && err != ENOSYS && err != EPERM && err != EACCES) {
            if (outError) {
                *outError = [NSString stringWithFormat:@"clonefile failed: %s (errno=%d)", strerror(err), err];
            }
            return NO;
        }
    }
    if (outUsedClonefile) *outUsedClonefile = NO;
    if (!MCPSnapshotRecursiveCopy(src, dst, 0)) {
        if (outError) *outError = @"Recursive container copy fallback failed";
        return NO;
    }
    return YES;
}

/// Recursively set uid/gid without ever following symlinks (lstat + lchown).
static void MCPSnapshotNormalizeOwnership(const char *path, uid_t uid, gid_t gid, NSUInteger depth) {
    if (!path || depth > kMCPMaxCopyDepth) return;
    struct stat st;
    if (lstat(path, &st) != 0) return;

    (void)lchown(path, uid, gid);
    if (!S_ISDIR(st.st_mode)) return;

    DIR *dir = opendir(path);
    if (!dir) return;
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        char child[PATH_MAX];
        int n = snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
        if (n < 0 || n >= (int)sizeof(child)) continue;
        MCPSnapshotNormalizeOwnership(child, uid, gid, depth + 1);
    }
    closedir(dir);
}

static void MCPSnapshotWalkTree(const char *root,
                                const char *relPrefix,
                                NSMutableDictionary<NSString *, NSDictionary *> *outFiles,
                                uint64_t *ioFileCount,
                                uint64_t *ioTotalBytes,
                                uint64_t *ioHashBudgetLeft,
                                uint64_t singleFileHashLimit,
                                NSUInteger depth) {
    if (!root || depth > kMCPMaxCopyDepth || outFiles.count >= kMCPMaxWalkEntries) return;
    DIR *dir = opendir(root);
    if (!dir) return;

    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL && outFiles.count < kMCPMaxWalkEntries) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        char full[PATH_MAX];
        int nf = snprintf(full, sizeof(full), "%s/%s", root, ent->d_name);
        if (nf < 0 || nf >= (int)sizeof(full)) continue;

        char rel[PATH_MAX];
        int nr = (relPrefix && relPrefix[0] != '\0')
            ? snprintf(rel, sizeof(rel), "%s/%s", relPrefix, ent->d_name)
            : snprintf(rel, sizeof(rel), "%s", ent->d_name);
        if (nr < 0 || nr >= (int)sizeof(rel)) continue;

        struct stat st;
        if (lstat(full, &st) != 0) continue;

        if (S_ISDIR(st.st_mode)) {
            MCPSnapshotWalkTree(full, rel, outFiles, ioFileCount, ioTotalBytes, ioHashBudgetLeft, singleFileHashLimit, depth + 1);
        } else if (S_ISREG(st.st_mode)) {
            uint64_t sz = (st.st_size > 0) ? (uint64_t)st.st_size : 0;
            (*ioFileCount)++;
            (*ioTotalBytes) += sz;
            NSMutableDictionary *meta = [NSMutableDictionary dictionaryWithCapacity:4];
            meta[@"size"] = @(sz);
            meta[@"mtime"] = @((int64_t)st.st_mtimespec.tv_sec);
            meta[@"mtime_nsec"] = @((int64_t)st.st_mtimespec.tv_nsec);
            if (singleFileHashLimit > 0 && ioHashBudgetLeft && *ioHashBudgetLeft >= sz && sz <= singleFileHashLimit) {
                NSString *hash = MCPSnapshotSHA256File(full);
                if (hash.length > 0) {
                    meta[@"sha256"] = hash;
                    *ioHashBudgetLeft -= sz;
                }
            }
            NSString *relKey = [NSString stringWithUTF8String:rel];
            if (relKey.length > 0) outFiles[relKey] = [meta copy];
        } else if (S_ISLNK(st.st_mode)) {
            char linkBuf[PATH_MAX + 1];
            ssize_t len = readlink(full, linkBuf, PATH_MAX);
            if (len >= 0) {
                linkBuf[len] = '\0';
                NSString *relKey = [NSString stringWithUTF8String:rel];
                if (relKey.length > 0) {
                    outFiles[relKey] = @{
                        @"type": @"symlink",
                        @"target": [NSString stringWithUTF8String:linkBuf] ?: @""
                    };
                }
            }
        }
    }
    closedir(dir);
}

static void MCPSnapshotRemovePath(NSString *path) {
    if (!path.length) return;
    [[NSFileManager defaultManager] removeItemAtPath:path error:NULL];
}

@implementation MCPAppSnapshot

+ (instancetype)sharedInstance {
    static MCPAppSnapshot *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[MCPAppSnapshot alloc] init];
    });
    return instance;
}

+ (NSArray<NSDictionary *> *)toolDefinitions {
    return @[
        @{
            @"name": @"app_snapshot",
            @"description": @"Create, list, restore, diff, or delete atomic snapshots of an installed app's data container (Documents, Library, optional tmp and App Group containers) using APFS clonefile(2) CoW with recursive copy fallback, atomic backup/rename-swap restore, and symlink-safe lchown(501,501) ownership normalization.",
            @"annotations": @{
                @"title": @"App Container Snapshot (APFS CoW)",
                @"readOnlyHint": @NO,
                @"destructiveHint": @NO,
                @"idempotentHint": @NO,
                @"openWorldHint": @NO
            },
            @"inputSchema": @{
                @"type": @"object",
                @"required": @[@"action", @"bundle_id"],
                @"properties": @{
                    @"action": @{
                        @"type": @"string",
                        @"enum": @[@"create", @"list", @"restore", @"delete", @"diff"]
                    },
                    @"bundle_id": @{
                        @"type": @"string",
                        @"description": @"Target installed application bundle identifier."
                    },
                    @"snapshot_id": @{
                        @"type": @"string",
                        @"description": @"Snapshot identifier (auto-generated on create if omitted; required for restore/delete/diff)."
                    },
                    @"include_tmp": @{
                        @"type": @"boolean",
                        @"default": @NO
                    },
                    @"include_group_containers": @{
                        @"type": @"boolean",
                        @"default": @NO
                    },
                    @"kill_before_restore": @{
                        @"type": @"boolean",
                        @"default": @YES
                    },
                    @"compute_hashes": @{
                        @"type": @"boolean",
                        @"default": @NO,
                        @"description": @"Raise SHA-256 hashing cap for diff verification (default hashes small files <=1MB up to 16MB total to preserve <150ms create speed)."
                    }
                }
            }
        }
    ];
}

- (nullable NSDictionary *)resolveAppContainers:(NSString *)bundleId
                                        appInfo:(NSDictionary * _Nullable * _Nullable)outInfo
                                          error:(NSString * _Nullable * _Nullable)error {
    NSString *infoErr = nil;
    NSDictionary *info = [[AppManager sharedInstance] appInfoForBundleId:bundleId error:&infoErr];
    if (![info isKindOfClass:[NSDictionary class]] || info.count == 0) {
        if (error) *error = infoErr ?: [NSString stringWithFormat:@"App not found: %@", bundleId];
        return nil;
    }
    NSString *rawDataPath = info[@"data_container_path"] ?: info[@"data_container"];
    NSString *canonicalData = nil;
    if (!MCPSnapshotIsAllowedContainerPath(rawDataPath, NO, &canonicalData)) {
        if (error) *error = [NSString stringWithFormat:@"Invalid or disallowed data container path for %@", bundleId];
        return nil;
    }
    NSMutableDictionary *groups = [NSMutableDictionary dictionary];
    NSDictionary *rawGroups = [info[@"group_containers"] isKindOfClass:[NSDictionary class]] ? info[@"group_containers"] : nil;
    for (NSString *gid in rawGroups) {
        if (!MCPSnapshotIsValidIdentifier(gid, 128)) continue;
        NSString *canonicalGroup = nil;
        if (MCPSnapshotIsAllowedContainerPath(rawGroups[gid], YES, &canonicalGroup)) {
            groups[gid] = canonicalGroup;
        }
    }
    if (outInfo) *outInfo = info;
    return @{
        @"data_container": canonicalData,
        @"group_containers": [groups copy]
    };
}

- (nullable NSDictionary *)createSnapshotForBundleId:(NSString *)bundleId
                                          snapshotId:(nullable NSString *)snapshotId
                                          includeTmp:(BOOL)includeTmp
                              includeGroupContainers:(BOOL)includeGroups
                                               error:(NSString * _Nullable * _Nullable)error {
    NSMutableDictionary *args = [@{
        @"action": @"create",
        @"bundle_id": bundleId ?: @"",
        @"include_tmp": @(includeTmp),
        @"include_group_containers": @(includeGroups)
    } mutableCopy];
    if (snapshotId.length > 0) args[@"snapshot_id"] = snapshotId;
    return [self handleAppSnapshotWithArgs:args error:error];
}

- (nullable NSDictionary *)handleCheckpointAliasWithArgs:(NSDictionary *)args
                                                   error:(NSString * _Nullable * _Nullable)error {
    if (![args isKindOfClass:[NSDictionary class]]) {
        if (error) *error = @"Invalid checkpoint arguments";
        return nil;
    }
    NSMutableDictionary *mapped = [args mutableCopy];
    if (!mapped[@"snapshot_id"] && mapped[@"checkpoint_id"]) {
        mapped[@"snapshot_id"] = mapped[@"checkpoint_id"];
    }
    NSDictionary *res = [self handleAppSnapshotWithArgs:mapped error:error];
    if (!res) return nil;
    NSMutableDictionary *out = [res mutableCopy];
    if (out[@"snapshot_id"] && !out[@"checkpoint_id"]) {
        out[@"checkpoint_id"] = out[@"snapshot_id"];
    }
    if (out[@"snapshot_path"] && !out[@"checkpoint_path"]) {
        out[@"checkpoint_path"] = out[@"snapshot_path"];
    }
    return out;
}

- (nullable NSDictionary *)handleAppSnapshotWithArgs:(NSDictionary *)args
                                               error:(NSString * _Nullable * _Nullable)error {
    uint64_t startNS = MCPNow();
    if (error) *error = nil;
    if (![args isKindOfClass:[NSDictionary class]]) {
        if (error) *error = @"Invalid arguments for app_snapshot";
        return nil;
    }

    NSString *action = MCPSnapshotCleanString(args[@"action"]).lowercaseString;
    NSString *bundleId = MCPSnapshotCleanString(args[@"bundle_id"]);
    NSString *safeBundle = MCPSnapshotSafeBundleKey(bundleId);
    if (!safeBundle) {
        if (error) *error = @"Invalid bundle_id";
        return nil;
    }

    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *bundleStoreDir = [kMCPSnapshotRootDir stringByAppendingPathComponent:safeBundle];

    if ([action isEqualToString:@"list"]) {
        NSArray<NSString *> *entries = [fm contentsOfDirectoryAtPath:bundleStoreDir error:NULL] ?: @[];
        NSMutableArray<NSDictionary *> *items = [NSMutableArray array];
        for (NSString *name in [entries sortedArrayUsingSelector:@selector(compare:)]) {
            if ([name hasPrefix:@"."]) continue;
            NSString *snapDir = [bundleStoreDir stringByAppendingPathComponent:name];
            if (!MCPSnapshotIsDirectoryNoFollow(snapDir)) continue;
            NSString *manifestPath = [snapDir stringByAppendingPathComponent:@"manifest.json"];
            NSData *data = [NSData dataWithContentsOfFile:manifestPath];
            NSDictionary *manifest = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL] : nil;
            if ([manifest isKindOfClass:[NSDictionary class]]) {
                NSMutableDictionary *summary = [NSMutableDictionary dictionary];
                for (NSString *k in @[@"snapshot_id", @"bundle_id", @"app_version", @"short_version",
                                      @"created_at", @"created_at_iso", @"file_count", @"bytes",
                                      @"method", @"subdirs", @"include_tmp", @"include_group_containers"]) {
                    if (manifest[k]) summary[k] = manifest[k];
                }
                summary[@"snapshot_path"] = snapDir;
                [items addObject:summary];
            } else {
                [items addObject:@{@"snapshot_id": name, @"snapshot_path": snapDir, @"manifest_missing": @YES}];
            }
        }
        return @{
            @"ok": @YES,
            @"action": @"list",
            @"bundle_id": bundleId,
            @"count": @(items.count),
            @"snapshots": items
        };
    }

    NSString *snapshotId = MCPSnapshotCleanString(args[@"snapshot_id"]);
    if ([action isEqualToString:@"create"]) {
        if (!snapshotId.length) {
            NSString *shortUUID = [[NSUUID UUID].UUIDString substringToIndex:8].lowercaseString;
            snapshotId = [NSString stringWithFormat:@"snap-%lld-%@",
                          (long long)[[NSDate date] timeIntervalSince1970], shortUUID];
        }
    }
    if (!MCPSnapshotIsValidIdentifier(snapshotId, 64)) {
        if (error) *error = @"Invalid or missing snapshot_id (allowed: [a-zA-Z0-9._-], max 64 chars)";
        return nil;
    }

    NSString *snapDir = [bundleStoreDir stringByAppendingPathComponent:snapshotId];

    if ([action isEqualToString:@"delete"]) {
        if (!MCPSnapshotIsDirectoryNoFollow(snapDir)) {
            if (error) *error = [NSString stringWithFormat:@"Snapshot '%@' not found for %@", snapshotId, bundleId];
            return nil;
        }
        NSError *rmErr = nil;
        if (![fm removeItemAtPath:snapDir error:&rmErr]) {
            if (error) *error = rmErr.localizedDescription ?: @"Failed to delete snapshot";
            return nil;
        }
        return @{
            @"ok": @YES,
            @"action": @"delete",
            @"bundle_id": bundleId,
            @"snapshot_id": snapshotId,
            @"deleted": @YES
        };
    }

    NSDictionary *appInfo = nil;
    NSDictionary *containers = [self resolveAppContainers:bundleId appInfo:&appInfo error:error];
    if (!containers) return nil;
    NSString *dataContainer = containers[@"data_container"];
    NSDictionary<NSString *, NSString *> *groupContainers = containers[@"group_containers"];

    if ([action isEqualToString:@"create"]) {
        BOOL includeTmp = MCPSnapshotBoolArg(args[@"include_tmp"], NO);
        BOOL includeGroups = MCPSnapshotBoolArg(args[@"include_group_containers"], NO);
        BOOL computeHashes = MCPSnapshotBoolArg(args[@"compute_hashes"], NO);

        NSError *dirErr = nil;
        if (![fm createDirectoryAtPath:bundleStoreDir withIntermediateDirectories:YES attributes:nil error:&dirErr]) {
            if (error) *error = dirErr.localizedDescription ?: @"Failed to create snapshot directory";
            return nil;
        }
        if (MCPSnapshotIsDirectoryNoFollow(snapDir)) {
            if (error) *error = [NSString stringWithFormat:@"Snapshot '%@' already exists for %@", snapshotId, bundleId];
            return nil;
        }

        NSString *stageDir = [bundleStoreDir stringByAppendingPathComponent:
                              [NSString stringWithFormat:@".stage_%@", [NSUUID UUID].UUIDString]];
        NSString *stageContainerDir = [stageDir stringByAppendingPathComponent:@"container"];
        if (![fm createDirectoryAtPath:stageContainerDir withIntermediateDirectories:YES attributes:nil error:&dirErr]) {
            if (error) *error = dirErr.localizedDescription ?: @"Failed to create snapshot staging directory";
            return nil;
        }

        BOOL allClonefile = YES;
        BOOL anyCloned = NO;
        NSMutableArray<NSString *> *capturedSubdirs = [NSMutableArray array];
        NSMutableDictionary<NSString *, NSDictionary *> *filesMap = [NSMutableDictionary dictionary];
        uint64_t fileCount = 0;
        uint64_t totalBytes = 0;
        uint64_t singleLimit = computeHashes ? kMCPForcedHashSingleFileLimit : kMCPDefaultHashSingleFileLimit;
        uint64_t hashBudget = computeHashes ? kMCPForcedHashTotalBudget : kMCPDefaultHashTotalBudget;

        NSArray<NSString *> *targetSubdirs = includeTmp
            ? @[@"Documents", @"Library", @"tmp"]
            : @[@"Documents", @"Library"];

        BOOL failed = NO;
        NSString *opErr = nil;

        for (NSString *sub in targetSubdirs) {
            NSString *src = [dataContainer stringByAppendingPathComponent:sub];
            if (!MCPSnapshotIsDirectoryNoFollow(src)) continue;
            NSString *dst = [stageContainerDir stringByAppendingPathComponent:sub];
            BOOL usedClone = NO;
            if (!MCPSnapshotCloneOrCopyTree(src.fileSystemRepresentation, dst.fileSystemRepresentation, &usedClone, &opErr)) {
                failed = YES;
                break;
            }
            anyCloned = YES;
            if (!usedClone) allClonefile = NO;
            [capturedSubdirs addObject:sub];
            MCPSnapshotWalkTree(dst.fileSystemRepresentation, sub.UTF8String, filesMap,
                                &fileCount, &totalBytes, &hashBudget, singleLimit, 0);
        }

        NSMutableArray<NSString *> *capturedGroups = [NSMutableArray array];
        if (!failed && includeGroups && groupContainers.count > 0) {
            NSString *stageGroupsDir = [stageDir stringByAppendingPathComponent:@"groups"];
            [fm createDirectoryAtPath:stageGroupsDir withIntermediateDirectories:YES attributes:nil error:NULL];
            for (NSString *gid in [groupContainers.allKeys sortedArrayUsingSelector:@selector(compare:)]) {
                NSString *srcGroup = groupContainers[gid];
                NSString *dstGroup = [stageGroupsDir stringByAppendingPathComponent:gid];
                BOOL usedClone = NO;
                if (!MCPSnapshotCloneOrCopyTree(srcGroup.fileSystemRepresentation, dstGroup.fileSystemRepresentation, &usedClone, &opErr)) {
                    failed = YES;
                    break;
                }
                anyCloned = YES;
                if (!usedClone) allClonefile = NO;
                [capturedGroups addObject:gid];
                NSString *prefix = [@"__group__/" stringByAppendingString:gid];
                MCPSnapshotWalkTree(dstGroup.fileSystemRepresentation, prefix.UTF8String, filesMap,
                                    &fileCount, &totalBytes, &hashBudget, singleLimit, 0);
            }
        }

        if (failed) {
            MCPSnapshotRemovePath(stageDir);
            if (error) *error = opErr ?: @"Snapshot creation failed";
            return nil;
        }

        NSString *method = (anyCloned && allClonefile) ? @"clonefile" : @"copy";
        NSTimeInterval nowTS = [[NSDate date] timeIntervalSince1970];
        NSString *appVersion = appInfo[@"version"] ?: @"";
        NSString *shortVersion = appInfo[@"short_version"] ?: @"";

        NSDictionary *manifest = @{
            @"snapshot_id": snapshotId,
            @"bundle_id": bundleId,
            @"app_version": appVersion,
            @"short_version": shortVersion,
            @"created_at": @(nowTS),
            @"created_at_iso": MCPSnapshotISO8601(nowTS),
            @"file_count": @(fileCount),
            @"bytes": @(totalBytes),
            @"method": method,
            @"subdirs": capturedSubdirs,
            @"include_tmp": @(includeTmp),
            @"include_group_containers": @(includeGroups),
            @"group_containers": capturedGroups,
            @"files": filesMap
        };

        NSError *jsonErr = nil;
        NSData *manifestData = [NSJSONSerialization dataWithJSONObject:manifest options:0 error:&jsonErr];
        NSString *manifestPath = [stageDir stringByAppendingPathComponent:@"manifest.json"];
        if (!manifestData || ![manifestData writeToFile:manifestPath options:NSDataWritingAtomic error:&jsonErr]) {
            MCPSnapshotRemovePath(stageDir);
            if (error) *error = jsonErr.localizedDescription ?: @"Failed to write snapshot manifest";
            return nil;
        }

        if (rename(stageDir.fileSystemRepresentation, snapDir.fileSystemRepresentation) != 0) {
            int err = errno;
            MCPSnapshotRemovePath(stageDir);
            if (error) *error = [NSString stringWithFormat:@"Failed to commit snapshot: %s", strerror(err)];
            return nil;
        }

        double elapsedMs = (MCPNow() - startNS) / 1000000.0;
        return @{
            @"ok": @YES,
            @"action": @"create",
            @"bundle_id": bundleId,
            @"snapshot_id": snapshotId,
            @"snapshot_path": snapDir,
            @"app_version": appVersion,
            @"short_version": shortVersion,
            @"created_at": @(nowTS),
            @"created_at_iso": MCPSnapshotISO8601(nowTS),
            @"file_count": @(fileCount),
            @"bytes": @(totalBytes),
            @"method": method,
            @"subdirs": capturedSubdirs,
            @"group_containers": capturedGroups,
            @"elapsed_ms": @(round(elapsedMs * 100.0) / 100.0)
        };
    }

    if (!MCPSnapshotIsDirectoryNoFollow(snapDir)) {
        if (error) *error = [NSString stringWithFormat:@"Snapshot '%@' not found for %@", snapshotId, bundleId];
        return nil;
    }
    NSString *manifestPath = [snapDir stringByAppendingPathComponent:@"manifest.json"];
    NSData *manifestData = [NSData dataWithContentsOfFile:manifestPath];
    NSDictionary *manifest = manifestData ? [NSJSONSerialization JSONObjectWithData:manifestData options:0 error:NULL] : nil;
    if (![manifest isKindOfClass:[NSDictionary class]]) {
        if (error) *error = [NSString stringWithFormat:@"Snapshot manifest missing or corrupt for '%@'", snapshotId];
        return nil;
    }

    if ([action isEqualToString:@"diff"]) {
        NSDictionary *savedFiles = [manifest[@"files"] isKindOfClass:[NSDictionary class]] ? manifest[@"files"] : @{};
        NSArray<NSString *> *subdirs = [manifest[@"subdirs"] isKindOfClass:[NSArray class]] ? manifest[@"subdirs"] : @[@"Documents", @"Library"];
        BOOL includeGroups = [manifest[@"include_group_containers"] boolValue];

        NSMutableDictionary<NSString *, NSDictionary *> *liveFiles = [NSMutableDictionary dictionary];
        uint64_t liveCount = 0;
        uint64_t liveBytes = 0;
        uint64_t hashBudget = kMCPForcedHashTotalBudget;
        for (NSString *sub in subdirs) {
            NSString *liveSub = [dataContainer stringByAppendingPathComponent:sub];
            if (!MCPSnapshotIsDirectoryNoFollow(liveSub)) continue;
            MCPSnapshotWalkTree(liveSub.fileSystemRepresentation, sub.UTF8String, liveFiles,
                                &liveCount, &liveBytes, &hashBudget, kMCPDefaultHashSingleFileLimit, 0);
        }
        if (includeGroups) {
            NSArray<NSString *> *savedGroups = [manifest[@"group_containers"] isKindOfClass:[NSArray class]] ? manifest[@"group_containers"] : @[];
            for (NSString *gid in savedGroups) {
                NSString *liveGroup = groupContainers[gid];
                if (!liveGroup.length) continue;
                NSString *prefix = [@"__group__/" stringByAppendingString:gid];
                MCPSnapshotWalkTree(liveGroup.fileSystemRepresentation, prefix.UTF8String, liveFiles,
                                    &liveCount, &liveBytes, &hashBudget, kMCPDefaultHashSingleFileLimit, 0);
            }
        }

        NSMutableArray<NSString *> *added = [NSMutableArray array];
        NSMutableArray<NSString *> *removed = [NSMutableArray array];
        NSMutableArray<NSDictionary *> *modified = [NSMutableArray array];
        NSUInteger unchanged = 0;

        for (NSString *rel in [liveFiles.allKeys sortedArrayUsingSelector:@selector(compare:)]) {
            NSDictionary *oldMeta = savedFiles[rel];
            NSDictionary *newMeta = liveFiles[rel];
            if (!oldMeta) {
                [added addObject:rel];
                continue;
            }
            BOOL same = NO;
            NSString *oldType = oldMeta[@"type"] ?: @"file";
            NSString *newType = newMeta[@"type"] ?: @"file";
            if (![oldType isEqualToString:newType]) {
                same = NO;
            } else if ([oldType isEqualToString:@"symlink"]) {
                same = [oldMeta[@"target"] isEqualToString:newMeta[@"target"]];
            } else if (oldMeta[@"sha256"] && newMeta[@"sha256"]) {
                same = [oldMeta[@"sha256"] isEqualToString:newMeta[@"sha256"]];
            } else {
                same = ([oldMeta[@"size"] unsignedLongLongValue] == [newMeta[@"size"] unsignedLongLongValue] &&
                        [oldMeta[@"mtime"] longLongValue] == [newMeta[@"mtime"] longLongValue] &&
                        [oldMeta[@"mtime_nsec"] longLongValue] == [newMeta[@"mtime_nsec"] longLongValue]);
            }
            if (same) {
                unchanged++;
            } else {
                [modified addObject:@{
                    @"path": rel,
                    @"old_size": oldMeta[@"size"] ?: @0,
                    @"new_size": newMeta[@"size"] ?: @0
                }];
            }
        }
        for (NSString *rel in [savedFiles.allKeys sortedArrayUsingSelector:@selector(compare:)]) {
            if (!liveFiles[rel]) [removed addObject:rel];
        }

        double elapsedMs = (MCPNow() - startNS) / 1000000.0;
        return @{
            @"ok": @YES,
            @"action": @"diff",
            @"bundle_id": bundleId,
            @"snapshot_id": snapshotId,
            @"added": added,
            @"removed": removed,
            @"modified": modified,
            @"unchanged_count": @(unchanged),
            @"total_changes": @(added.count + removed.count + modified.count),
            @"elapsed_ms": @(round(elapsedMs * 100.0) / 100.0)
        };
    }

    if ([action isEqualToString:@"restore"]) {
        BOOL killBefore = MCPSnapshotBoolArg(args[@"kill_before_restore"], YES);
        BOOL killedApp = NO;
        if (killBefore) {
            killedApp = [[AppManager sharedInstance] killApp:bundleId error:nil];
            usleep(150000);
        }

        NSString *snapContainerDir = [snapDir stringByAppendingPathComponent:@"container"];
        NSArray<NSString *> *subdirs = [manifest[@"subdirs"] isKindOfClass:[NSArray class]] ? manifest[@"subdirs"] : @[@"Documents", @"Library"];
        BOOL includeGroups = [manifest[@"include_group_containers"] boolValue];
        NSArray<NSString *> *savedGroups = [manifest[@"group_containers"] isKindOfClass:[NSArray class]] ? manifest[@"group_containers"] : @[];

        NSMutableArray<NSDictionary *> *swapPlan = [NSMutableArray array];
        NSString *txUUID = [[NSUUID UUID].UUIDString substringToIndex:8].lowercaseString;

        for (NSString *sub in subdirs) {
            NSString *src = [snapContainerDir stringByAppendingPathComponent:sub];
            if (!MCPSnapshotIsDirectoryNoFollow(src)) continue;
            NSString *target = [dataContainer stringByAppendingPathComponent:sub];
            NSString *parent = dataContainer;
            NSString *stage = [parent stringByAppendingPathComponent:[NSString stringWithFormat:@".iosmcp_stage_%@_%@", sub, txUUID]];
            NSString *bak = [parent stringByAppendingPathComponent:[NSString stringWithFormat:@".iosmcp_bak_%@_%@", sub, txUUID]];
            [swapPlan addObject:@{@"label": sub, @"src": src, @"target": target, @"stage": stage, @"bak": bak}];
        }

        if (includeGroups) {
            NSString *snapGroupsDir = [snapDir stringByAppendingPathComponent:@"groups"];
            for (NSString *gid in savedGroups) {
                NSString *src = [snapGroupsDir stringByAppendingPathComponent:gid];
                NSString *target = groupContainers[gid];
                if (!MCPSnapshotIsDirectoryNoFollow(src) || !target.length) continue;
                NSString *parent = [target stringByDeletingLastPathComponent];
                NSString *stage = [parent stringByAppendingPathComponent:[NSString stringWithFormat:@".iosmcp_stage_%@_%@", gid, txUUID]];
                NSString *bak = [parent stringByAppendingPathComponent:[NSString stringWithFormat:@".iosmcp_bak_%@_%@", gid, txUUID]];
                [swapPlan addObject:@{@"label": [@"group:" stringByAppendingString:gid], @"src": src, @"target": target, @"stage": stage, @"bak": bak}];
            }
        }

        if (swapPlan.count == 0) {
            if (error) *error = @"Snapshot contains no restorable directories";
            return nil;
        }

        // Phase 1: stage all trees in sibling temp directories and normalize ownership (no symlinks followed).
        BOOL allClone = YES;
        NSString *stageErr = nil;
        NSMutableArray<NSDictionary *> *stagedItems = [NSMutableArray array];
        for (NSDictionary *item in swapPlan) {
            BOOL usedClone = NO;
            NSString *src = item[@"src"];
            NSString *stage = item[@"stage"];
            if (!MCPSnapshotCloneOrCopyTree(src.fileSystemRepresentation, stage.fileSystemRepresentation, &usedClone, &stageErr)) {
                for (NSDictionary *prev in stagedItems) {
                    MCPSnapshotRemovePath(prev[@"stage"]);
                }
                if (error) *error = stageErr ?: @"Failed to stage snapshot for restore";
                return nil;
            }
            if (!usedClone) allClone = NO;
            MCPSnapshotNormalizeOwnership(stage.fileSystemRepresentation, kMCPMobileUID, kMCPMobileGID, 0);
            [stagedItems addObject:item];
        }

        // Phase 2: atomic swap (old -> .bak, stage -> target) with full rollback on failure.
        NSMutableArray<NSDictionary *> *swappedItems = [NSMutableArray array];
        NSMutableArray<NSString *> *restoredLabels = [NSMutableArray array];
        BOOL swapFailed = NO;
        NSString *swapErr = nil;

        for (NSDictionary *item in stagedItems) {
            NSString *target = item[@"target"];
            NSString *stage = item[@"stage"];
            NSString *bak = item[@"bak"];
            BOOL hadTarget = MCPSnapshotIsDirectoryNoFollow(target);

            if (hadTarget) {
                if (rename(target.fileSystemRepresentation, bak.fileSystemRepresentation) != 0) {
                    swapErr = [NSString stringWithFormat:@"Failed moving %@ to backup: %s", item[@"label"], strerror(errno)];
                    swapFailed = YES;
                    break;
                }
            }
            if (rename(stage.fileSystemRepresentation, target.fileSystemRepresentation) != 0) {
                swapErr = [NSString stringWithFormat:@"Failed swapping staged %@ into place: %s", item[@"label"], strerror(errno)];
                if (hadTarget) {
                    (void)rename(bak.fileSystemRepresentation, target.fileSystemRepresentation);
                }
                swapFailed = YES;
                break;
            }
            NSMutableDictionary *doneItem = [item mutableCopy];
            doneItem[@"had_target"] = @(hadTarget);
            [swappedItems addObject:doneItem];
            [restoredLabels addObject:item[@"label"]];
        }

        if (swapFailed) {
            for (NSInteger i = (NSInteger)swappedItems.count - 1; i >= 0; i--) {
                NSDictionary *doneItem = swappedItems[(NSUInteger)i];
                NSString *target = doneItem[@"target"];
                NSString *bak = doneItem[@"bak"];
                NSString *stage = doneItem[@"stage"];
                (void)rename(target.fileSystemRepresentation, stage.fileSystemRepresentation);
                if ([doneItem[@"had_target"] boolValue]) {
                    (void)rename(bak.fileSystemRepresentation, target.fileSystemRepresentation);
                }
            }
            for (NSDictionary *item in stagedItems) {
                MCPSnapshotRemovePath(item[@"stage"]);
            }
            if (error) *error = swapErr ?: @"Atomic restore swap failed (rolled back)";
            return nil;
        }

        // Phase 3: cleanup backup directories after full commit.
        for (NSDictionary *doneItem in swappedItems) {
            if ([doneItem[@"had_target"] boolValue]) {
                MCPSnapshotRemovePath(doneItem[@"bak"]);
            }
        }

        double elapsedMs = (MCPNow() - startNS) / 1000000.0;
        return @{
            @"ok": @YES,
            @"action": @"restore",
            @"bundle_id": bundleId,
            @"snapshot_id": snapshotId,
            @"restored_subdirs": restoredLabels,
            @"file_count": manifest[@"file_count"] ?: @0,
            @"bytes": manifest[@"bytes"] ?: @0,
            @"method": allClone ? @"clonefile" : @"copy",
            @"killed_app": @(killedApp),
            @"elapsed_ms": @(round(elapsedMs * 100.0) / 100.0)
        };
    }

    if (error) *error = [NSString stringWithFormat:@"Invalid app_snapshot action '%@': expected create, list, restore, delete, or diff", action];
    return nil;
}

@end
