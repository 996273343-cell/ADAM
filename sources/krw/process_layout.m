#import "krw.h"
#import "kpf.h"

#import <sys/sysctl.h>

// Runs the kpf kernel patchfinder on the bundled exact-build kernelcache and
// exposes the process/sandbox layout fields needed by the sandbox-token and
// credential code. Mirrors the layout API added in the FilzaJailed27 vendored
// Terminus copy (GPL-3.0).

static KPFResult gResult;
static BOOL gDerived;
static NSString *gError;
static dispatch_once_t gOnce;

static NSString *SysctlString(const char *name)
{
    char value[128] = {0};
    size_t size = sizeof value - 1;
    if (sysctlbyname(name, value, &size, NULL, 0) != 0) return nil;
    return @(value);
}

static NSString *ArgumentValue(NSArray<NSString *> *arguments, NSString *prefix)
{
    for (NSString *argument in arguments) {
        if ([argument hasPrefix:prefix]) {
            return [argument substringFromIndex:prefix.length];
        }
    }
    return nil;
}

static NSString *ResolveKernelcachePath(void)
{
    NSString *explicitPath = ArgumentValue(NSProcessInfo.processInfo.arguments,
                                           @"--kpf-kernelcache=");
    if (explicitPath.length &&
        [NSFileManager.defaultManager fileExistsAtPath:explicitPath]) {
        return explicitPath;
    }

    NSString *machine = SysctlString("hw.machine");
    NSString *build = SysctlString("kern.osversion");
    NSMutableArray<NSString *> *names = [NSMutableArray array];
    if (machine.length && build.length) {
        // Bundled kernelcaches use the profile identifier convention, which
        // lowercases the machine name (iphone18,4-24A437).
        [names addObject:[NSString stringWithFormat:@"kernelcache.%@-%@",
            machine.lowercaseString, build]];
        [names addObject:[NSString stringWithFormat:@"kernelcache.%@-%@",
            machine, build]];
    }
    [names addObject:@"kernelcache"];
    for (NSString *name in names) {
        NSString *path = [NSBundle.mainBundle pathForResource:name
                                                      ofType:nil];
        if (path.length) return path;
    }

    // The KRW engine keeps a downloaded/cached copy here when nothing is
    // bundled in the app.
    NSURL *cachesURL = [[[NSFileManager defaultManager]
        URLsForDirectory:NSCachesDirectory inDomains:NSUserDomainMask]
        firstObject];
    NSURL *directoryURL = [cachesURL
        URLByAppendingPathComponent:@"Kernelcaches" isDirectory:YES];
    NSString *cached = [[directoryURL
        URLByAppendingPathComponent:
            [NSString stringWithFormat:@"kernelcache.%@-%@.im4p",
                machine.lowercaseString ?: @"", build ?: @""]].path copy];
    if ([NSFileManager.defaultManager fileExistsAtPath:cached]) return cached;
    return nil;
}

static void DeriveOnce(void)
{
    dispatch_once(&gOnce, ^{
        NSString *path = ResolveKernelcachePath();
        if (!path.length) {
            gError = @"no bundled kernelcache for the patchfinder";
            return;
        }
        char error[256] = {0};
        if (kpf_derive_file(path.fileSystemRepresentation, &gResult, error,
                            sizeof error) != 0) {
            gError = [NSString stringWithFormat:@"kpf: %s", error];
            return;
        }
        gDerived = YES;
    });
}

NSString *KRWProcessLayoutLastError(void)
{
    DeriveOnce();
    if (gDerived) return nil;
    return gError ?: @"kpf layout unavailable";
}

BOOL krw_process_layout(KRWProcessLayout *layout)
{
    if (!layout) return NO;
    DeriveOnce();
    if (!gDerived || !gResult.allproc || !gResult.procROOffset ||
        !gResult.credLabelOffset) {
        return NO;
    }
    layout->allproc = gResult.allproc;
    layout->procPidOffset = gResult.procPidOffset;
    layout->procROOffset = gResult.procROOffset;
    layout->procROCredOffset = gResult.procROCredOffset;
    layout->credLabelOffset = gResult.credLabelOffset;
    layout->labelSandboxOffset = gResult.labelSandboxOffset;
    return YES;
}
