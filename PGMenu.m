#import <UIKit/UIKit.h>
#import <objc/runtime.h>

static NSString *gTok;
static NSDate *gFuture;
static UIWindow *gWin;
static UILabel *gStatus;
static int gTries;
static int gHits;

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

static NSString *loadTok(void) {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *p = [docs stringByAppendingPathComponent:@"token.txt"];
    NSString *t = [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:nil];
    if (!t.length) {
        p = [[NSBundle mainBundle] pathForResource:@"token" ofType:@"txt"];
        t = [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:nil];
    }
    return [t stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
}

static NSString *tokGet(id self, SEL _cmd) {
    NSString *t = loadTok();
    if (t.length) gTok = t;
    return gTok;
}

static NSDate *expGet(id self, SEL _cmd) { return gFuture; }

static void hookClass(const char *name) {
    Class c = objc_getClass(name);
    if (!c) return;
    Method tm = class_getInstanceMethod(c, sel_registerName("token"));
    if (tm) { method_setImplementation(tm, (IMP)tokGet); gHits++; }
    Method em = class_getInstanceMethod(c, sel_registerName("expirationDate"));
    if (em) { method_setImplementation(em, (IMP)expGet); gHits++; }
}

static void run(void) {
    gTok = loadTok();
    gFuture = [NSDate dateWithTimeIntervalSinceNow:3000];
    hookClass("FIRAppCheckToken");
    hookClass("GACAppCheckToken");
    hookClass("GACAppCheckStoredToken");
    hookClass("FIRAppCheckTokenResult");
    note([NSString stringWithFormat:@"hooked %d, tok %lu", gHits, (unsigned long)gTok.length]);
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
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ run(); });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ build(); });
}
