#import <UIKit/UIKit.h>
#import <objc/runtime.h>

static UIWindow *gWin;
static UILabel *gStatus;
static int gTries, gHooked;
static int gTokHits, gExpHits, gForceHits, gLimitedHits;

static UIWindowScene *activeScene(void) {
    for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
        if (s.activationState == UISceneActivationStateForegroundActive &&
            [s isKindOfClass:UIWindowScene.class])
            return (UIWindowScene *)s;
    }
    return nil;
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

@interface PGRes : NSObject
@end
@implementation PGRes
- (NSString *)token { return loadTok(); }
- (NSError *)error { return nil; }
- (NSDate *)expirationDate { return [NSDate dateWithTimeIntervalSinceNow:1700]; }
@end

static NSString *tokGet(id self, SEL _cmd) { gTokHits++; return loadTok(); }
static NSDate *expGet(id self, SEL _cmd) {
    gExpHits++;
    return [NSDate dateWithTimeIntervalSinceNow:1700];
}

static void forceGet(id self, SEL _cmd, BOOL force, void (^completion)(id)) {
    gForceHits++;
    if (completion)
        dispatch_async(dispatch_get_main_queue(), ^{ completion([PGRes new]); });
}

static void limitedGet(id self, SEL _cmd, void (^completion)(id)) {
    gLimitedHits++;
    if (completion)
        dispatch_async(dispatch_get_main_queue(), ^{ completion([PGRes new]); });
}

static void hook(Class c, const char *sel, IMP imp) {
    if (!c) return;
    Method m = class_getInstanceMethod(c, sel_registerName(sel));
    if (m) { method_setImplementation(m, imp); gHooked++; }
}

static void refresh(void) {
    if (!gStatus) return;
    gStatus.text = [NSString stringWithFormat:@"hooked %d tok %lu | tk %d exp %d force %d lim %d",
                    gHooked, (unsigned long)loadTok().length,
                    gTokHits, gExpHits, gForceHits, gLimitedHits];
}

static void run(void) {
    const char *classes[] = {"FIRAppCheckToken", "GACAppCheckToken",
                             "GACAppCheckStoredToken", "FIRAppCheckTokenResult"};
    for (int i = 0; i < 4; i++) {
        Class c = objc_getClass(classes[i]);
        hook(c, "token", (IMP)tokGet);
        hook(c, "expirationDate", (IMP)expGet);
    }
    Class ac = objc_getClass("FIRAppCheck");
    hook(ac, "getTokenForcingRefresh:completion:", (IMP)forceGet);
    hook(ac, "tokenForcingRefresh:completion:", (IMP)forceGet);
    hook(ac, "limitedUseTokenWithCompletion:", (IMP)limitedGet);
    refresh();
    [NSTimer scheduledTimerWithTimeInterval:1.0 repeats:YES
                                    block:^(NSTimer *t) { refresh(); }];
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
