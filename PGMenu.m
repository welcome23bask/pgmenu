#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>
#import <dlfcn.h>

static UIWindow *gWin;
static UILabel *gStatus;
static int gTries, gTokCalls, gStCalls, gInitCalls, gStrCalls;
static char gTokBuf[8192];

typedef void *(*str_new_t)(const char *);
static str_new_t pStrNew;

static void loadTok(void) {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *p = [docs stringByAppendingPathComponent:@"token.txt"];
    NSString *t = [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:nil];
    if (!t.length)
        t = [NSString stringWithContentsOfFile:[[NSBundle mainBundle] pathForResource:@"token" ofType:@"txt"]
                                     encoding:NSUTF8StringEncoding error:nil];
    t = [t stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    gTokBuf[0] = 0;
    if (t.length < sizeof(gTokBuf))
        strcpy(gTokBuf, t.UTF8String);
}

static uintptr_t findUnity(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *n = _dyld_get_image_name(i);
        if (n && strstr(n, "UnityFramework"))
            return _dyld_get_image_vmaddr_slide(i);
    }
    return 0;
}

static uintptr_t patchSlot(uintptr_t base, uintptr_t rva, void *fn) {
    uintptr_t *slot = (uintptr_t *)(base + rva);
    uintptr_t orig = *slot & 0x0000000FFFFFFFFF;
    vm_protect(mach_task_self(), (vm_address_t)slot, sizeof(void *), false,
               VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    *slot = (uintptr_t)fn | 0x1000000000000ULL;
    return orig;
}

static void *tokStub(void *m) {
    gTokCalls++;
    return pStrNew(gTokBuf);
}

static long statusStub(void *m) {
    gStCalls++;
    return 1;
}

static void initStub(int v, void *m) {
    gInitCalls++;
}

static void *strStub(void *m) {
    gStrCalls++;
    return NULL;
}

static UIWindowScene *activeScene(void) {
    for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
        if (s.activationState == UISceneActivationStateForegroundActive &&
            [s isKindOfClass:UIWindowScene.class])
            return (UIWindowScene *)s;
    }
    return nil;
}

static void refresh(void) {
    if (!gStatus) return;
    gStatus.text = [NSString stringWithFormat:@"tok %d st %d init %d str %d",
                    gTokCalls, gStCalls, gInitCalls, gStrCalls];
}

static void run(void) {
    loadTok();
    pStrNew = (str_new_t)dlsym(RTLD_DEFAULT, "il2cpp_string_new");
    uintptr_t base = findUnity();
    if (!base || !pStrNew) {
        if (gStatus) gStatus.text = @"no base or no il2cpp";
        return;
    }
    patchSlot(base, 0xbbec688, (void *)tokStub);
    patchSlot(base, 0xbbec690, (void *)statusStub);
    patchSlot(base, 0xbbec6a8, (void *)initStub);
    patchSlot(base, 0xbbec6a0, (void *)strStub);
    refresh();
    [NSTimer scheduledTimerWithTimeInterval:1.0 repeats:YES block:^(NSTimer *t) { refresh(); }];
}

static void build(void) {
    UIWindowScene *sc = activeScene();
    if (!sc) {
        if (gTries++ < 60)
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
    refresh();
}

__attribute__((constructor)) static void start(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ run(); });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ build(); });
}
