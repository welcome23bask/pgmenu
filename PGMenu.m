#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <string.h>
#import <stdlib.h>

static UIWindow *gWin;
static UIView *gPanel;
static UITextView *gOut;

static UIWindowScene *activeScene(void) {
    for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
        if (s.activationState == UISceneActivationStateForegroundActive &&
            [s isKindOfClass:UIWindowScene.class])
            return (UIWindowScene *)s;
    }
    return nil;
}

static void out(NSString *s) {
    dispatch_async(dispatch_get_main_queue(), ^{
        gOut.text = [gOut.text stringByAppendingFormat:@"%@\n", s];
    });
}

static BOOL interesting(const char *n) {
    if (!n) return NO;
    return !strncmp(n, "GPG", 3) || !strncmp(n, "GMS", 3) ||
           strstr(n, "PlayGames") || strstr(n, "Integrity") || strstr(n, "Auth");
}

static void scan(void) {
    gOut.text = @"";
    int count = objc_getClassList(NULL, 0);
    Class *classes = (Class *)malloc(sizeof(Class) * count);
    objc_getClassList(classes, count);
    for (int i = 0; i < count; i++) {
        const char *n = class_getName(classes[i]);
        if (!interesting(n)) continue;
        out([NSString stringWithFormat:@"== %s", n]);
        unsigned int mc = 0;
        Method *ms = class_copyMethodList(classes[i], &mc);
        for (unsigned int j = 0; j < mc; j++)
            out([NSString stringWithFormat:@"   -%s", sel_getName(method_getName(ms[j]))]);
        free(ms);
    }
    free(classes);
    out(@"--- done ---");
}

static void build(void) {
    UIWindowScene *sc = activeScene();
    if (sc) gWin = [[UIWindow alloc] initWithWindowScene:sc];
    else gWin = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    gWin.windowLevel = UIWindowLevelAlert + 100;
    gWin.backgroundColor = UIColor.clearColor;
    gWin.rootViewController = [UIViewController new];
    [gWin makeKeyAndVisible];

    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    b.frame = CGRectMake(10, 150, 60, 60);
    b.backgroundColor = UIColor.redColor;
    b.layer.cornerRadius = 30;
    [b setTitle:@"PG" forState:UIControlStateNormal];
    [b setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    [b addAction:[UIAction actionWithHandler:^(UIAction *a){ gPanel.hidden = !gPanel.hidden; }]
        forControlEvents:UIControlEventTouchUpInside];
    [gWin.rootViewController.view addSubview:b];

    gPanel = [[UIView alloc] initWithFrame:CGRectMake(10, 220, 400, 560)];
    gPanel.backgroundColor = [UIColor colorWithWhite:0 alpha:0.92];
    gPanel.layer.cornerRadius = 10;
    gPanel.hidden = YES;
    [gWin.rootViewController.view addSubview:gPanel];

    UIButton *s = [UIButton buttonWithType:UIButtonTypeSystem];
    s.frame = CGRectMake(10, 10, 90, 34);
    [s setTitle:@"SCAN" forState:UIControlStateNormal];
    s.backgroundColor = [UIColor colorWithWhite:0.3 alpha:1];
    [s setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    [s addAction:[UIAction actionWithHandler:^(UIAction *a){ scan(); }]
        forControlEvents:UIControlEventTouchUpInside];
    [gPanel addSubview:s];

    gOut = [[UITextView alloc] initWithFrame:CGRectMake(10, 52, 380, 498)];
    gOut.backgroundColor = UIColor.blackColor;
    gOut.textColor = UIColor.greenColor;
    gOut.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightRegular];
    gOut.editable = NO;
    [gPanel addSubview:gOut];
}

__attribute__((constructor)) static void start(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ build(); });
}
