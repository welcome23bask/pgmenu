#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <string.h>

static UIWindow *gWin;
static UITextView *gOut;
static int gTries;

static UIWindowScene *activeScene(void) {
    for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
        if (s.activationState == UISceneActivationStateForegroundActive &&
            [s isKindOfClass:UIWindowScene.class])
            return (UIWindowScene *)s;
    }
    return nil;
}

static void scan(void) {
    NSMutableString *b = [NSMutableString string];
    int n = objc_getClassList(NULL, 0);
    Class *cs = (Class *)malloc(sizeof(Class) * n);
    objc_getClassList(cs, n);
    for (int i = 0; i < n; i++) {
        const char *nm = class_getName(cs[i]);
        if (!nm) continue;
        if (strstr(nm, "AppCheck") || strstr(nm, "AppAttest") || strstr(nm, "FIRApp"))
            [b appendFormat:@"%s\n", nm];
    }
    free(cs);
    gOut.text = b.length ? b : @"no matches";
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

    gOut = [[UITextView alloc] initWithFrame:CGRectMake(8, 140, gWin.bounds.size.width - 16, 420)];
    gOut.backgroundColor = [UIColor colorWithWhite:0 alpha:0.9];
    gOut.textColor = UIColor.greenColor;
    gOut.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightRegular];
    gOut.editable = NO;
    [gWin.rootViewController.view addSubview:gOut];

    UIButton *btn = [UIButton buttonWithType:UIButtonTypeSystem];
    btn.frame = CGRectMake(8, 100, 80, 32);
    [btn setTitle:@"SCAN" forState:UIControlStateNormal];
    [btn addAction:[UIAction actionWithHandler:^(UIAction *a){ scan(); }]
        forControlEvents:UIControlEventTouchUpInside];
    [gWin.rootViewController.view addSubview:btn];
}

__attribute__((constructor)) static void start(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ build(); });
}
