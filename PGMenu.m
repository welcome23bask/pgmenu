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
    return NO;
}

static uintptr_t gTargets[3];
static int gCount;

static void patchAll(void) {
    uintptr_t b = ufBase();
    if (!b) { note(@"no UnityFramework"); return; }

    uintptr_t offs[3] = { 0x47EDC28, 0x47EE08C, 0x47EF9B4 };
    NSMutableString *r = [NSMutableString string];

    gCount = 0;
    for (int i = 0; i < 3; i++) {
        uintptr_t a = b + offs[i];
        uint32_t before = *(uint32_t *)a;
        if (before == 0 || before == 0xFFFFFFFF) { [r appendFormat:@"#%d bad\n", i]; continue; }
        if (!makeWritable(a)) { [r appendFormat:@"#%d prot\n", i]; continue; }
        gTargets[gCount++] = a;
        [r appendFormat:@"#%d rw %08x\n", i, before];
    }
    note(r);

    if (!gCount) return;

    thread_act_array_t threads;
    mach_msg_type_number_t count;
    task_suspend(mach_task_self());
    task_threads(mach_task_self(), &threads, &count);
    for (mach_msg_type_number_t i = 0; i < count; i++) thread_suspend(threads[i]);

    for (int i = 0; i < gCount; i++) {
        uint32_t insns[2] = { 0x52800020, 0xD65F03C0 };
        memcpy((void *)gTargets[i], insns, 8);
        sys_icache_invalidate((void *)gTargets[i], 8);
    }

    for (mach_msg_type_number_t i = 0; i < count; i++) thread_resume(threads[i]);
    vm_deallocate(mach_task_self(), (vm_address_t)threads, sizeof(thread_t) * count);
    task_resume(mach_task_self());

    note([NSString stringWithFormat:@"patched %d", gCount]);
}

static void poll(void) {
    if (ufBase()) { patchAll(); return; }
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

    gStatus = [[UILabel alloc] initWithFrame:CGRectMake(10, 220, bnd.size.width - 20, 110)];
    gStatus.numberOfLines = 0;
    gStatus.backgroundColor = [UIColor colorWithWhite:0 alpha:0.85];
    gStatus.textColor = UIColor.greenColor;
    gStatus.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    gStatus.text = gMsg;
    [gWin.rootViewController.view addSubview:gStatus];
}

__attribute__((constructor)) static void start(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.8 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ poll(); });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ build(); });
}
