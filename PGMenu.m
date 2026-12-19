#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <string.h>

extern void MSHookFunction(void *symbol, void *hook, void **old);

static UIWindow *gWin;
static UIView *gPanel;
static UILabel *gStatus;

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
    dispatch_async(dispatch_get_main_queue(), ^{ gStatus.text = s; });
}

static bool rTrue(void) { return true; }
static int  rZero(void) { return 0; }

static void *gOld[11];

static void installHooks(void) {
    uintptr_t b = ufBase();
    if (!b) { note(@"UnityFramework not found"); return; }

    uintptr_t bools[] = {
        0x47ED430, 0x47EDC28, 0x47EDD84, 0x47EDDDC,
        0x47EDF6C, 0x47EE398, 0x47ED8F4, 0x47EF5D8,
        0x47EE08C, 0x47EF9B4
    };
    for (int i = 0; i < 10; i++)
        MSHookFunction((void *)(b + bools[i]), (void *)rTrue, &gOld[i]);

    MSHookFunction((void *)(b + 0x47EDEEC), (void *)rZero, &gOld[10]);

    note([NSString stringWithFormat:@"11 hooks @ %p", (void *)b]);
}

static void build(void) {
    UIWindowScene *sc = activeScene();
    if (sc) gWin = [[UIWindow alloc] initWithWindowScene:sc];
    else gWin = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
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
    gStatus.text = @"...";
    [gPanel addSubview:gStatus];

    installHooks();
}

__attribute__((constructor)) static void start(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ build(); });
}
