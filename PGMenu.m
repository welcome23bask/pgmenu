#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>
#import <sys/mman.h>
#import <libkern/OSCacheControl.h>
#import <string.h>

static UIWindow *gWin;
static UILabel *gStatus;
static NSString *gMsg = @"init";
static int gTries;
static int gPoll;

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

static BOOL makeWritable(uintptr_t addr) {
    vm_size_t ps = vm_page_size;
    vm_address_t page = addr & ~(uintptr_t)(ps - 1);
    if (mprotect((void *)page, ps, PROT_READ | PROT_WRITE | PROT_EXEC) == 0) return YES;
    if (vm_protect(mach_task_self(), page, ps, false,
                   VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE | VM_PROT_COPY) == KERN_SUCCESS) return YES;
    if (vm_protect(mach_task_self(), page, ps, false,
                   VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE) == KERN_SUCCESS) return YES;
    return NO;
}

static BOOL patchOne(uintptr_t off) {
    uintptr_t b = ufBase();
    if (!b) { note(@"no UnityFramework"); return NO; }
    uintptr_t a = b + off;
    uint32_t before = *(uint32_t *)a;
    if (before == 0 || before == 0xFFFFFFFF) {
        note([NSString stringWithFormat:@"%lx bad %08x", (unsigned long)a, before]);
        return NO;
    }
    if (!makeWritable(a)) {
        note([NSString stringWithFormat:@"%lx prot fail", (unsigned long)a]);
        return NO;
    }
    uint32_t insns[2] = { 0x52800020, 0xD65F03C0 };
    memcpy((void *)a, insns, 8);
    sys_icache_invalidate((void *)a, 8);
    note([NSString stringWithFormat:@"%lx ok %08x", (unsigned long)a, before]);
    return YES;
}

static void patchAll(void) {
    patchOne(0x47EDC28);
    patchOne(0x47EE08C);
    patchOne(0x47EF9B4);
}

static void afterFound(void) {
    patchOne(0x47EDC28);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ patchOne(0x47EE08C); });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ patchOne(0x47EF9B4); });
}

static void poll(void) {
    if (ufBase()) { afterFound(); return; }
    if (gPoll++ < 300)
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.05 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ poll(); });
    else note(@"never loaded");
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
    [b addAction:[UIAction actionWithHandler:^(UIAction *a){ patchAll(); }]
        forControlEvents:UIControlEventTouchUpInside];
    [gWin.rootViewController.view addSubview:b];

    gStatus = [[UILabel alloc] initWithFrame:CGRectMake(10, 220, bnd.size.width - 20, 90)];
    gStatus.numberOfLines = 0;
    gStatus.backgroundColor = [UIColor colorWithWhite:0 alpha:0.85];
    gStatus.textColor = UIColor.greenColor;
    gStatus.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    gStatus.text = gMsg;
    [gWin.rootViewController.view addSubview:gStatus];
}

__attribute__((constructor)) static void start(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.6 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ poll(); });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ build(); });
}
