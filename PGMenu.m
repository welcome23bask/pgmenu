#import <UIKit/UIKit.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>
#import <sys/mman.h>
#import <dlfcn.h>
#import <string.h>

static char *gTok;
static void *gStrA, *gStrB;
static void *(*pStrNew)(const char *);
static volatile int gA, gB;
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

static void note(NSString *s) {
    dispatch_async(dispatch_get_main_queue(), ^{ if (gStatus) gStatus.text = s; });
}

static BOOL makeRW(uintptr_t a) {
    vm_size_t ps = vm_page_size;
    uintptr_t page = a & ~(uintptr_t)(ps - 1);
    vm_protect(mach_task_self(), page, ps, TRUE, VM_PROT_READ | VM_PROT_WRITE);
    if (vm_protect(mach_task_self(), page, ps, FALSE,
                   VM_PROT_READ | VM_PROT_WRITE) == KERN_SUCCESS) return YES;
    if (mprotect((void *)page, ps, PROT_READ | PROT_WRITE) == 0) return YES;
    return NO;
}

static void *stubA(void *self) {
    gA++;
    if (!gStrA && pStrNew && gTok) gStrA = pStrNew(gTok);
    return gStrA;
}

static void *stubB(void *self) {
    gB++;
    if (!gStrB && pStrNew && gTok) gStrB = pStrNew(gTok);
    return gStrB;
}

static void refresh(void) {
    if (gStatus) gStatus.text = [NSString stringWithFormat:@"A %d  B %d", gA, gB];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ refresh(); });
}

static void run(void) {
    NSString *p = [[NSBundle mainBundle] pathForResource:@"token" ofType:@"txt"];
    NSString *t = [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:nil];
    t = [t stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (t.length) gTok = strdup(t.UTF8String);

    pStrNew = (void *(*)(const char *))dlsym(RTLD_DEFAULT, "il2cpp_string_new");
    if (!pStrNew) { note(@"no il2cpp_string_new"); return; }

    uintptr_t b = 0;
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *n = _dyld_get_image_name(i);
        if (n && strstr(n, "UnityFramework"))
            b = _dyld_get_image_vmaddr_slide(i);
    }
    if (!b) { note(@"no UnityFramework"); return; }

    uintptr_t sa = b + 0xbb0aca0;
    uintptr_t sb = b + 0xbb0abf0;
    if (!makeRW(sa) || !makeRW(sb)) { note(@"rw fail"); return; }
    *(uint64_t *)sa = (uint64_t)(uintptr_t)stubA | 0x1000000000000ULL;
    *(uint64_t *)sb = (uint64_t)(uintptr_t)stubB | 0x1000000000000ULL;

    refresh();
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
