#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <string.h>
#import <dlfcn.h>

typedef void (*HookFn)(void *symbol, void *hook, void **old);
static HookFn pHook;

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

static bool rTrue(void) { return true; }
static void *gOld[3];

static BOOL loadHook(void) {
    if (pHook) return YES;
    pHook = (HookFn)dlsym(RTLD_DEFAULT, "MSHookFunction");
    if (pHook) return YES;

    NSString *fw = [[[NSBundle mainBundle] bundlePath]
        stringByAppendingPathComponent:@"Frameworks/CydiaSubstrate.framework/CydiaSubstrate"];
    void *h = dlopen(fw.fileSystemRepresentation, RTLD_NOW);
    if (!h) h = dlopen(fw.fileSystemRepresentation, RTLD_LAZY);
    if (!h) { note([NSString stringWithFormat:@"dlopen failed: %s", dlerror()]); return NO; }
    pHook = (HookFn)dlsym(h, "MSHookFunction");
    if (!pHook) { note(@"dlsym failed"); return NO; }
    return YES;
}

static void installHooks(void) {
    if (!loadHook()) return;
    uintptr_t b = ufBase();
    if (!b) { note(@"no UnityFramework"); return; }

    uintptr_t addrs[] = { 0x47EDC28, 0x47EE08C, 0x47EF9B4 };
    for (int i = 0; i < 3; i++) {
        note([NSString stringWithFormat:@"hooking %d", i]);
        pHook((void *)(b + addrs[i]), (void *)rTrue, &gOld[i]);
    }
    note([NSString stringWithFormat:@"OK 3 hooks @ %p", (void *)b]);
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
