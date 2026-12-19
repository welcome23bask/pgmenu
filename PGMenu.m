#import <UIKit/UIKit.h>

static UIWindow *gWin;

__attribute__((constructor)) static void start(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        gWin = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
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
    });
}
