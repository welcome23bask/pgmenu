#import <UIKit/UIKit.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>
#import <sys/mman.h>
#import <libkern/OSCacheControl.h>
#import <string.h>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x4000
#endif

static NSString *gToken;
static uintptr_t gCave;
static UIWindow *gWin;
static UILabel *gStatus;
static int gTries;

static UIWindowScene *activeScene(void) {
    for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
        if (s.activationState == UISceneActivationStateForegroundActive &&
            [s isKindOfClass:UIWindowScene.class])
            return (UIWindowScene *)s;
    }
    return nil;
}

static uintptr_t ufBase(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *n = _dyld_get_image_name(i);
        if (n && strstr(n, "UnityFramework"))
            return _dyld_get_image_vmaddr_slide(i);
    }
    return 0;
}

static void note(NSString *s) {
    dispatch_async(dispatch_get_main_queue(), ^{ if (gStatus) gStatus.text = s; });
}

static uintptr_t allocNear(uintptr_t t) {
    vm_size_t ps = vm_page_size;
    for (uintptr_t d = 0x100000; d < 0x3000000; d += ps) {
        void *p = mmap((void *)(t - d), ps, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANON | MAP_FIXED_NOREPLACE, -1, 0);
        if (p != MAP_FAILED) return (uintptr_t)p;
    }
    for (uintptr_t d = 0x100000; d < 0x3000000; d += ps) {
        void *p = mmap((void *)(t + d), ps, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANON | MAP_FIXED_NOREPLACE, -1, 0);
        if (p != MAP_FAILED) return (uintptr_t)p;
    }
    return 0;
}

static BOOL hookString(uintptr_t target) {
    if (!gToken) return NO;
    gCave = allocNear(target);
    if (!gCave) return NO;
    uint32_t *c = (uint32_t *)gCave;
    c[0] = 0x58000040;
    c[1] = 0xD65F03C0;
    *(uintptr_t *)(gCave + 8) = (uintptr_t)(__bridge void *)gToken;
    sys_icache_invalidate((void *)gCave, 16);

    vm_size_t ps = vm_page_size;
    uintptr_t page = target & ~(uintptr_t)(ps - 1);
    if (mprotect((void *)page, ps, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) return NO;

    int64_t off = (int64_t)gCave - (int64_t)target;
    if (off % 4) return NO;
    int64_t imm = off / 4;
    if (imm < -(1 << 25) || imm >= (1 << 25)) return NO;
    *(uint32_t *)target = 0x14000000 | (uint32_t)(imm & 0x03FFFFFF);
    sys_icache_invalidate((void *)target, 4);
    return YES;
}

static void run(void) {
    NSString *p = [[NSBundle mainBundle] pathForResource:@"token" ofType:@"txt"];
    gToken = [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:nil];
    gToken = [gToken stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (!gToken.length) { note(@"no token file"); return; }
    uintptr_t b = ufBase();
    if (!b) { note(@"no UnityFramework"); return; }
    BOOL ok = hookString(b + 0x47EDC08);
    note([NSString stringWithFormat:@"hook %@ cave %p", ok ? @"ok" : @"FAIL", (void *)gCave]);
}

static void build(void) {
    UIWindowScene *sc = activeScene();
    if (!sc) {
        if (gTries++ < 40)
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ build(); });
        return;
    }
    gWin = [[UIWindow alloc] initWithWindowScene:sc];
    gWin.windowLevel = UIWindowLevelAlert + 100;
    gWin.backgroundColor = UIColor.clearColor;
    gWin.rootViewController = [UIViewController new];
    [gWin makeKeyAndVisible];
    gStatus = [[UILabel alloc] initWithFrame:CGRectMake(10, 150, gWin.bounds.size.width - 20, 60)];
    gStatus.numberOfLines = 0;
    gStatus.backgroundColor = [UIColor colorWithWhite:0 alpha:0.85];
    gStatus.textColor = UIColor.greenColor;
    gStatus.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    gStatus.text = @"...";
    [gWin.rootViewController.view addSubview:gStatus];
}

__attribute__((constructor)) static void start(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ run(); });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ build(); });
}
