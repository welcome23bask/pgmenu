#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <string.h>
#import <stdlib.h>

static UIWindow *gWin;
static UIView *gPanel;
static UITextView *gOut;
static UILabel *gStatus;

static UIWindowScene *activeScene(void) {
    for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
        if (s.activationState == UISceneActivationStateForegroundActive &&
            [s isKindOfClass:UIWindowScene.class])
            return (UIWindowScene *)s;
    }
    return nil;
}

static BOOL interesting(const char *n) {
    if (!n) return NO;
    return !strncmp(n, "GPG", 3) || !strncmp(n, "GMS", 3) ||
           strstr(n, "PlayGames") || strstr(n, "Integrity") || strstr(n, "Auth");
}

static void scan(void) {
    gStatus.text = @"scanning...";
    NSMutableString *buf = [NSMutableString string];
    int count = objc_getClassList(NULL, 0);
    Class *classes = (Class *)malloc(sizeof(Class) * count);
    objc_getClassList(classes, count);
    int hits = 0;
    for (int i = 0; i < count; i++) {
        const char *n = class_getName(classes[i]);
        if (!interesting(n)) continue;
        hits++;
        [buf appendFormat:@"== %s\n", n];
        unsigned int mc = 0;
        Method *ms = class_copyMethodList(classes[i], &mc);
        for (unsigned int j = 0; j < mc; j++)
            [buf appendFormat:@"   -%s\n", sel_getName(method_getName(ms[j]))];
        free(ms);
    }
    free(classes);
    gStatus.text = [NSString stringWithFormat:@"total %d, matched %d", count, hits];
    gOut.text = hits ? buf : @"no matches";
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

    gPanel = [[UIView alloc] initWithFrame:bnd];
    gPanel.backgroundColor = [UIColor colorWithWhite:0 alpha:0.88];
    gPanel.hidden = YES;
    [gWin.rootViewController.view addSubview:gPanel];

    gStatus = [[UILabel alloc] initWithFrame:CGRectMake(10, 60, bnd.size.width - 20, 24)];
    gStatus.text = @"ready";
    gStatus.textColor = UIColor.yellowColor;
    gStatus.font = [UIFont boldSystemFontOfSize:14];
    [gPanel addSubview:gStatus];

    UIButton *s = [UIButton buttonWithType:UIButtonTypeSystem];
    s.frame = CGRectMake(10, 90, 90, 34);
    [s setTitle:@"SCAN" forState:UIControlStateNormal];
    s.backgroundColor = [UIColor colorWithWhite:0.3 alpha:1];
    [s setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    [s addAction:[UIAction actionWithHandler:^(UIAction *a){ scan(); }]
        forControlEvents:UIControlEventTouchUpInside];
    [gPanel addSubview:s];

    gOut = [[UITextView alloc] initWithFrame:CGRectMake(10, 132, bnd.size.width - 20, bnd.size.height - 150)];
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
