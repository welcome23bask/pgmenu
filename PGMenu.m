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

static BOOL pageWritable(uintptr_t addr) {
    vm_size_t ps = vm_page_size;
    vm_address_t page = addr & ~(uintptr_t)(ps - 1);
    if (mprotect((void *)page, ps, PROT_READ | PROT_WRITE | PROT_EXEC) == 0) return YES;
    if (vm_protect(mach_task_self(), page, ps, TRUE,
                   VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE) == KERN_SUCCESS)
        return mprotect((void *)page, ps, PROT_READ | PROT_WRITE | PROT_EXEC) == 0;
    if (vm_protect(mach_task_self(), page, ps, FALSE,
                   VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE | VM_PROT_COPY) == KERN_SUCCESS)
        return YES;
    return NO;
}

static BOOL noThreadInside(uintptr_t a) {
    thread_act_array_t th;
    mach_msg_type_number_t c;
    if (task_threads(mach_task_self(), &th, &c) != KERN_SUCCESS) return NO;
    BOOL ok = YES;
    for (mach_msg_type_number_t i = 0; i < c; i++) {
        arm_thread_state64_t st;
        mach_msg_type_number_t sc = ARM_THREAD_STATE64_COUNT;
        if (thread_get_state(th[i], ARM_THREAD_STATE64, (thread_state_t)&st, &sc) == KERN_SUCCESS) {
            uintptr_t pc = (uintptr_t)st.__pc;
            if (pc >= a && pc < a + 0x40) { ok = NO; break; }
        }
    }
    vm_deallocate(mach_task_self(), (vm_address_t)th, sizeof(thread_t) * c);
    return ok;
}

static void writePatch(uintptr_t a) {
    *(uint32_t *)a = 0x52800020;
    sys_icache_invalidate((void *)a, 4);
    note([NSString stringWithFormat:@"%lx ok", (unsigned long)a]);
}

static uintptr_t gTarget;
static int gWait;

static void tryPatch(void) {
    if (!gTarget) { note(@"no UnityFramework"); return; }
    if (!noThreadInside(gTarget)) {
        if (gWait++ < 400)
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.025 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ tryPatch(); });
        else note(@"busy timeout");
        return;
    }
    if (!pageWritable(gTarget)) { note(@"page ro"); return; }
    writePatch(gTarget);
}

static void early(void) {
    uintptr_t b = ufBase();
    if (!b) { note(@"no UnityFramework"); return; }
    gTarget = b + 0x47EDC28;
    gWait = 0;
    tryPatch();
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
    [b addAction:[UIAction actionWithHandler:^(UIAction *a){ early(); }]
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
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ early(); });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ build(); });
}
