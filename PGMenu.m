#import <UIKit/UIKit.h>

static UIWindow *gWin;

static UIWindowScene *activeScene(void) {
    for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
        if (s.activationState == UISceneActivationStateForegroundActive &&
            [s isKindOfClass:UIWindowScene.class])
            return (UIWindowScene *)s;
    }
    return nil;
}

static void build(void) {
    UIWindowScene *sc = activeScene();
    if (sc) {
        gWin = [[UIWindow alloc] initWithWindowScene:sc];
    } else {
        gWin = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    }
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
    [gWin.rootViewController.view addSubview:b];

    UILabel *l = [[UILabel alloc] initWithFrame:CGRectMake(10, 215, 200, 20)];
    l.text = @"LOADED";
    l.textColor = UIColor.whiteColor;
    [gWin.rootViewController.view addSubview:l];

    UIAlertController *a =
        [UIAlertController alertControllerWithTitle:@"PGMenu loaded"
                                            message:@"objc build, scene attached"
                                     preferredStyle:UIAlertControllerStyleAlert];
    [a addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    [gWin.rootViewController presentViewController:a animated:YES completion:nil];
}

__attribute__((constructor)) static void start(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ build(); });
}
