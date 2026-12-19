#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>
#import <libkern/OSCacheControl.h>
#import <string.h>

static UIWindow *gWin;
static UIView *gPanel;
static UILabel *gStatus;
static NSString *gMsg = @"...";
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
    gMsg = s;
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gStatus) gStatus.text = s;
    });
}

static BOOL patchRet(uintptr_t addr, uint32_t val) {
    vm_address_t page = addr & ~0xFFFULL;
    if (vm_protect(mach_task_self(), page, 0x4000, false,
                   VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE) != KERN_SUCCESS)
        return NO;
    uint32_t insns[2];
    insns[0] = 0x52800000 | ((val & 0xFFFF) << 5);
    insns[1] = 0xD65F03C0;
    memcpy((void *)addr, insns, 8);
    sys_icache_invalidate((void *)addr, 8);
    return YES;
}

static void installHooks(void) {
    uintptr_t b = ufBase();
    if (!b) { note(@"no UnityFramework"); return; }

    uintptr_t addrs[] = { 0x47EDC28, 0x47EE08C, 0x47EF9B4 };
    int ok = 0;
    for (int i = 0; i < 3; i++) {
        if (patchRet(b + addrs[i], 1)) ok++;
    }
    note([NSString stringWithFormat:@"patched %d/3 @ %p", ok, (void *)b]);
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

    CGRect bnd = gWin.bounds;

    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    b.frame = CGRectMake(10, 150, 60, 60);
    b.backgroundColor = UIColor.redColor;
    b.layer.cornerRadius = 30;
    [b setTitle:@"PG" forState:UIControlStateNormal];
    [b setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    [b addAction:[UIAction actionWithHandler:^(UIAction *a){ gPanel.hidden = !gPanel.hidden; }]
        forControlEvents:UIControlEventTouchUpInside];
    [gWin.rootViewController.view addSubview:b];

    gPanel = [[UIView alloc] initWithFrame:CGRectMake(10, 220, bnd.size.width - 20, 50)];
    gPanel.backgroundColor = [UIColor colorWithWhite:0 alpha:0.9];
    gPanel.layer.cornerRadius = 10;
    gPanel.hidden = YES;
    [gWin.rootViewController.view addSubview:gPanel];

    gStatus = [[UILabel alloc] initWithFrame:CGRectMake(10, 8, bnd.size.width - 40, 34)];
    gStatus.numberOfLines = 0;
    gStatus.textColor = UIColor.greenColor;
    gStatus.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    gStatus.text = gMsg;
    [gPanel addSubview:gStatus];
}

__attribute__((constructor)) static void start(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ installHooks(); });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ build(); });
}
