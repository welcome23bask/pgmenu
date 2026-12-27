#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <unistd.h>

typedef struct { float x, y, z; } V3;

static UIWindow *gOverlay, *gMenuWin;
static UIView *gPanel, *gEspView;
static BOOL gEsp = NO, gAim = NO, gAimz = NO, gEspz = NO, gMenuOpen = NO;
static BOOL gEspLine = NO, gEspDist = NO, gEspName = NO, gRadar = NO, gChest = NO;
static float gFovPct = 35.0f, gSmooth = 100.0f;
static CGPoint gMenuPos;
static CGRect gBoxes[32];
static char gText[32][96];
static CGPoint gRadarDots[32];
static int gRadarCount, gBoxCount, gTick;
static UILabel *gFovVal, *gSmoVal;

static void logLine(NSString *s) {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *p = [docs stringByAppendingPathComponent:@"hook.log"];
    NSString *old = [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:nil] ?: @"";
    if (old.length > 16000) old = [old substringFromIndex:old.length - 16000];
    [[old stringByAppendingFormat:@"%@\n", s] writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:nil];
}

/* auth_v2 body: u16 keyBytes, u16 valBytes, UTF-16 chars with a per-capture 16-bit shift */
static const char *gKeys[] = { "device_id", "cpu_model", "ram", "uniq_id", "apk_sig", "version",
                               "cpu_frequency", "platform", "hash", "id_seed", "app_check_status", "cpu_cores",
                               "status", "err", "err_code", "req_id", "msg", "message",
                               "app_version", "token", "meta_urls", "bundles", "result", "code" };

static int findShift(const uint8_t *b, NSUInteger n) {
    if (n < 6) return -1;
    int kb0 = b[0] | (b[1] << 8);
    if (kb0 <= 0 || kb0 > 40 || n < (NSUInteger)(4 + kb0)) return -1;
    int kc = kb0 / 2;
    for (int s = 0; s < 256; s++) {
        char key[40];
        int ok = 1;
        for (int i = 0; i < kc; i++) {
            char c = (char)((b[4 + i * 2] + s) & 0xFF);
            if (!((c >= 'a' && c <= 'z') || c == '_')) { ok = 0; break; }
            key[i] = c;
        }
        if (!ok) continue;
        key[kc] = 0;
        for (int k = 0; k < 24; k++)
            if (strcmp(key, gKeys[k]) == 0) return s;
    }
    return -1;
}

static void decodeBody(NSData *d, char *out, int outsz) {
    out[0] = 0;
    const uint8_t *b = d.bytes;
    NSUInteger n = d.length;
    if (!b || n < 6) return;
    int shift = findShift(b, n);
    if (shift < 0) return;
    char buf[1400];
    int bl = 0;
    NSUInteger pos = 0;
    while (pos + 4 <= n && bl < 1300) {
        int kb = b[pos] | (b[pos + 1] << 8);
        int vb = b[pos + 2] | (b[pos + 3] << 8);
        pos += 4;
        int kc = kb / 2, vc = vb / 2;
        if (kc < 0 || kc > 60 || vc < 0 || vc > 600) break;
        if (pos + (NSUInteger)kb + (NSUInteger)vb > n) break;
        for (int i = 0; i < kc && bl < 1300; i++) buf[bl++] = (char)((b[pos + i * 2] + shift) & 0xFF);
        if (bl < 1300) buf[bl++] = '=';
        pos += kb;
        for (int i = 0; i < vc && bl < 1300; i++) {
            char cc = (char)((b[pos + i * 2] + shift) & 0xFF);
            if (cc >= 32 && cc < 127) buf[bl++] = cc;
        }
        if (bl < 1300) buf[bl++] = ' ';
        pos += vb;
    }
    buf[bl] = 0;
    snprintf(out, outsz, "%s", buf);
}

static const char *overrideValue(const char *key) {
    if (strcmp(key, "device_id") == 0)    return "9D66083C-576E-449C-A565-80604FD24211";
    if (strcmp(key, "hash") == 0)         return "9120219b-2580-44ac-b9d7-79c4c847de0d";
    if (strcmp(key, "uniq_id") == 0)      return "332489474";
    if (strcmp(key, "device_model") == 0) return "iPhone17,4";
    if (strcmp(key, "ram") == 0)          return "7653";
    if (strcmp(key, "cpu_cores") == 0)    return "6";
    return NULL;
}

static BOOL bodyHasIdentity(const uint8_t *b, NSUInteger n, int shift) {
    NSUInteger pos = 0;
    while (pos + 4 <= n) {
        int kb = b[pos] | (b[pos + 1] << 8);
        int vb = b[pos + 2] | (b[pos + 3] << 8);
        NSUInteger p = pos + 4;
        if (kb < 0 || vb < 0 || kb > 120 || vb > 1600 || p + (NSUInteger)kb + (NSUInteger)vb > n) return NO;
        int kc = kb / 2, vc = vb / 2;
        char key[64];
        int kk = kc < 63 ? kc : 63;
        for (int i = 0; i < kk; i++) key[i] = (char)((b[p + i * 2] + shift) & 0xFF);
        key[kk] = 0;
        if (strcmp(key, "hash") == 0 && vc >= 8) return YES;
        if (strcmp(key, "uniq_id") == 0 && vc >= 4) return YES;
        pos = p + (NSUInteger)kb + (NSUInteger)vb;
    }
    return NO;
}

static NSData *rewriteAuthBody(NSData *orig, int *outHasId) {
    const uint8_t *b = orig.bytes;
    NSUInteger n = orig.length;
    if (!b || n < 8) return nil;
    int shift = findShift(b, n);
    if (shift < 0) return nil;
    BOOL hasId = bodyHasIdentity(b, n, shift);
    if (outHasId) *outHasId = hasId ? 1 : 0;
    uint8_t p0 = (uint8_t)((b[4] + shift) & 0xFF);
    uint16_t raw0 = (uint16_t)(b[4] | (b[5] << 8));
    uint16_t k16 = (uint16_t)(p0 - raw0);

    NSMutableData *out = [NSMutableData dataWithCapacity:n];
    NSUInteger pos = 0;
    int changed = 0;
    while (pos + 4 <= n) {
        int kb = b[pos] | (b[pos + 1] << 8);
        int vb = b[pos + 2] | (b[pos + 3] << 8);
        NSUInteger p = pos + 4;
        if (kb < 0 || vb < 0 || kb > 120 || vb > 1600 || p + (NSUInteger)kb + (NSUInteger)vb > n) return nil;
        int kc = kb / 2, vc = vb / 2;
        char key[64], val[800];
        int kk = kc < 63 ? kc : 63;
        for (int i = 0; i < kk; i++) key[i] = (char)((b[p + i * 2] + shift) & 0xFF);
        key[kk] = 0;
        int vv = vc < 799 ? vc : 799;
        for (int i = 0; i < vv; i++) val[i] = (char)((b[p + kb + i * 2] + shift) & 0xFF);
        val[vv] = 0;
        pos = p + (NSUInteger)kb + (NSUInteger)vb;

        const char *ov = NULL;
        if (strcmp(key, "app_check_status") == 0) ov = "unavailable";
        else if (!hasId) ov = overrideValue(key);
        if (ov) {
            int L = (int)strlen(ov);
            memcpy(val, ov, L);
            val[L] = 0;
            vc = L;
            vb = vc * 2;
            changed = 1;
        }
        uint16_t hkb = (uint16_t)kb, hvb = (uint16_t)vb;
        [out appendBytes:&hkb length:2];
        [out appendBytes:&hvb length:2];
        for (int i = 0; i < kc; i++) {
            uint16_t raw = (uint16_t)((uint8_t)key[i] - k16);
            [out appendBytes:&raw length:2];
        }
        for (int i = 0; i < vc; i++) {
            uint16_t raw = (uint16_t)((uint8_t)val[i] - k16);
            [out appendBytes:&raw length:2];
        }
    }
    if (!changed) return nil;
    return out;
}

static NSData *fixData(NSData *body) {
    if (!body || body.length < 8) return body;
    int hasId = 0;
    NSData *nb = rewriteAuthBody(body, &hasId);
    if (!nb) return body;
    char dec[1500];
    decodeBody(nb, dec, sizeof(dec));
    logLine([NSString stringWithFormat:@"REWRITE auth_v2 id=%d len=%lu -> %lu :: %s",
             hasId, (unsigned long)body.length, (unsigned long)nb.length, dec]);
    return nb;
}

static NSURLRequest *fixReq(NSURLRequest *req) {
    if (!req || ![req.URL.path containsString:@"auth_v2"]) return req;
    NSData *body = req.HTTPBody;
    NSData *nb = fixData(body);
    if (nb == body) return req;
    NSMutableURLRequest *m = [req mutableCopy];
    m.HTTPBody = nb;
    [m setValue:[NSString stringWithFormat:@"%lu", (unsigned long)nb.length] forHTTPHeaderField:@"Content-Length"];
    return m;
}

static void logResp(NSData *d, NSURLResponse *r) {
    NSInteger code = [(NSHTTPURLResponse *)r statusCode];
    char dec[1500];
    decodeBody(d, dec, sizeof(dec));
    if (dec[0])
        logLine([NSString stringWithFormat:@"resp %ld len=%lu :: %s", (long)code, (unsigned long)d.length, dec]);
    else
        logLine([NSString stringWithFormat:@"resp %ld len=%lu (undecoded)", (long)code, (unsigned long)d.length]);
}

@interface ESPView : UIView
@end
@implementation ESPView
- (void)drawRect:(CGRect)r {
    CGContextRef ctx = UIGraphicsGetCurrentContext();
    if (!ctx) return;

    if (gAim || gAimz) {
        CGFloat rad = r.size.height * (gFovPct / 100.0f);
        CGContextSetLineWidth(ctx, 1.5);
        CGContextSetStrokeColorWithColor(ctx, [UIColor colorWithWhite:1.0 alpha:0.4].CGColor);
        CGContextStrokeEllipseInRect(ctx, CGRectMake(r.size.width * 0.5f - rad, r.size.height * 0.5f - rad, rad * 2, rad * 2));
    }

    CGContextSetLineWidth(ctx, 2.0);
    CGContextSetStrokeColorWithColor(ctx, [UIColor colorWithRed:1.0 green:0.2 blue:0.2 alpha:1.0].CGColor);
    for (int i = 0; i < gBoxCount; i++) {
        CGRect b = gBoxes[i];
        CGContextStrokeRect(ctx, b);
        if (gEspLine) {
            CGContextSetLineWidth(ctx, 1.0);
            CGContextMoveToPoint(ctx, r.size.width * 0.5f, r.size.height);
            CGContextAddLineToPoint(ctx, CGRectGetMidX(b), CGRectGetMinY(b));
            CGContextStrokePath(ctx);
            CGContextSetLineWidth(ctx, 2.0);
        }
        if (gText[i][0]) {
            NSString *s = [NSString stringWithUTF8String:gText[i]];
            NSDictionary *at = @{ NSFontAttributeName: [UIFont boldSystemFontOfSize:10],
                                  NSForegroundColorAttributeName: [UIColor colorWithRed:1.0 green:0.9 blue:0.2 alpha:1.0] };
            [s drawAtPoint:CGPointMake(CGRectGetMidX(b) - 28, CGRectGetMinY(b) - 13) withAttributes:at];
        }
    }
    if (gRadar) {
        CGPoint c = CGPointMake(r.size.width - 66, 66);
        CGFloat rad = 55;
        CGContextSetLineWidth(ctx, 1.5);
        CGContextSetStrokeColorWithColor(ctx, [UIColor colorWithWhite:1 alpha:0.55].CGColor);
        CGContextStrokeEllipseInRect(ctx, CGRectMake(c.x - rad, c.y - rad, rad * 2, rad * 2));
        CGContextSetFillColorWithColor(ctx, [UIColor redColor].CGColor);
        for (int i = 0; i < gRadarCount; i++)
            CGContextFillEllipseInRect(ctx, CGRectMake(gRadarDots[i].x - 3, gRadarDots[i].y - 3, 6, 6));
    }
}
@end

@interface PGM : NSObject
@end
@implementation PGM
- (void)toggle:(id)s {
    gMenuOpen = !gMenuOpen;
    BOOL open = gMenuOpen;
    dispatch_async(dispatch_get_main_queue(), ^{
        gPanel.hidden = !open;
        gMenuWin.frame = CGRectMake(gMenuPos.x, gMenuPos.y, open ? 344 : 44, open ? 280 : 44);
    });
}
- (void)pan:(UIPanGestureRecognizer *)g {
    CGPoint t = [g translationInView:nil];
    gMenuPos.x += t.x;
    gMenuPos.y += t.y;
    gMenuWin.frame = CGRectMake(gMenuPos.x, gMenuPos.y, gMenuOpen ? 344 : 44, gMenuOpen ? 280 : 44);
    [g setTranslation:CGPointZero inView:nil];
}
- (void)swChanged:(UISwitch *)sw {
    switch (sw.tag) {
        case 1: gEsp = sw.isOn; break;
        case 2: gAim = sw.isOn; break;
        case 3: gEspLine = sw.isOn; break;
        case 4: gChest = sw.isOn; break;
        case 5: gEspDist = sw.isOn; break;
        case 6: gRadar = sw.isOn; break;
        case 7: gEspName = sw.isOn; break;
        case 8: gAimz = sw.isOn; break;
        case 9: gEspz = sw.isOn; break;
    }
    logLine([NSString stringWithFormat:@"sw%ld=%d", (long)sw.tag, sw.isOn]);
}
- (void)fovChanged:(UISlider *)s {
    gFovPct = s.value;
    dispatch_async(dispatch_get_main_queue(), ^{ gFovVal.text = [NSString stringWithFormat:@"%d", (int)gFovPct]; });
}
- (void)smoChanged:(UISlider *)s {
    gSmooth = s.value;
    dispatch_async(dispatch_get_main_queue(), ^{ gSmoVal.text = [NSString stringWithFormat:@"%d", (int)gSmooth]; });
}
@end
static PGM *gMenuTarget;

#pragma mark - App Attest bypass

static BOOL gAttestDone = NO;

static void attestSwizzle(Class c, int tries) {
    Method m = class_getInstanceMethod(c, @selector(isSupported));
    if (m) method_setImplementation(m, imp_implementationWithBlock(^BOOL(id _self) { return NO; }));

    Method mg = class_getInstanceMethod(c, @selector(generateKeyWithCompletionHandler:));
    if (mg) {
        IMP orig = method_getImplementation(mg);
        method_setImplementation(mg, imp_implementationWithBlock(^(id _self, id ch) {
            logLine(@"ATTEST generateKey CALLED");
            ((void (*)(id, SEL, id))orig)(_self, @selector(generateKeyWithCompletionHandler:), ch);
        }));
    }
    Method ma = class_getInstanceMethod(c, @selector(attestKey:clientDataHash:completionHandler:));
    if (ma) {
        IMP orig = method_getImplementation(ma);
        method_setImplementation(ma, imp_implementationWithBlock(^(id _self, id keyId, id hash, id ch) {
            logLine(@"ATTEST attestKey CALLED");
            ((void (*)(id, SEL, id, id, id))orig)(_self, @selector(attestKey:clientDataHash:completionHandler:), keyId, hash, ch);
        }));
    }
    gAttestDone = YES;
    logLine([NSString stringWithFormat:@"isSupported -> NO (tries=%d t=%.2f inst=%d gen=%d att=%d)",
             tries, CFAbsoluteTimeGetCurrent(), m != NULL, mg != NULL, ma != NULL]);
}

static void hookAttest(void) {
    if (gAttestDone) return;
    dlopen("/System/Library/Frameworks/DeviceCheck.framework/DeviceCheck", RTLD_NOW);
    Class c = NSClassFromString(@"DCAppAttestService");
    if (c) { attestSwizzle(c, 0); return; }
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0), ^{
        for (int i = 1; i <= 5000 && !gAttestDone; i++) {
            Class cc = NSClassFromString(@"DCAppAttestService");
            if (cc) { attestSwizzle(cc, i); return; }
            usleep(1000);
        }
        if (!gAttestDone) logLine(@"DCAppAttestService never appeared");
    });
}

#pragma mark - network log

static BOOL authish(NSString *p) {
    return [p containsString:@"auth"] || [p containsString:@"seed"] ||
           [p containsString:@"login"] || [p containsString:@"device"];
}

@interface PGDlg : NSProxy
{
    id _t;
    NSMutableDictionary *_bufs;
}
+ (instancetype)wrap:(id)t;
@end
@implementation PGDlg
+ (instancetype)wrap:(id)t {
    PGDlg *w = [PGDlg alloc];
    w->_t = t;
    w->_bufs = [NSMutableDictionary dictionary];
    return w;
}
- (BOOL)respondsToSelector:(SEL)s { return [_t respondsToSelector:s]; }
- (BOOL)conformsToProtocol:(Protocol *)p { return [_t conformsToProtocol:p]; }
- (id)methodSignatureForSelector:(SEL)s { return [_t methodSignatureForSelector:s]; }
- (void)forwardInvocation:(NSInvocation *)inv { [inv invokeWithTarget:_t]; }

- (void)URLSession:(NSURLSession *)s dataTask:(NSURLSessionDataTask *)t didReceiveData:(NSData *)d {
    if ([t.originalRequest.URL.path containsString:@"auth_v2"]) {
        NSValue *k = [NSValue valueWithPointer:(__bridge void *)t];
        NSMutableData *b = _bufs[k];
        if (!b) { b = [NSMutableData data]; _bufs[k] = b; }
        [b appendData:d];
    }
    if ([_t respondsToSelector:_cmd]) [_t URLSession:s dataTask:t didReceiveData:d];
}

- (void)URLSession:(NSURLSession *)s task:(NSURLSessionTask *)t didCompleteWithError:(NSError *)e {
    NSString *p = t.originalRequest.URL.path;
    if ([p containsString:@"auth_v2"]) {
        NSValue *k = [NSValue valueWithPointer:(__bridge void *)t];
        NSData *b = _bufs[k];
        logResp(b, t.response);
    } else if (authish(p ?: @"")) {
        logLine([NSString stringWithFormat:@"resp %ld %@", (long)[(NSHTTPURLResponse *)t.response statusCode], p ?: @"-"]);
    }
    if ([_t respondsToSelector:_cmd]) [_t URLSession:s task:t didCompleteWithError:e];
}
@end

static void note(NSURLRequest *req, NSData *body, char path) {
    if (!req) return;
    NSString *p = req.URL.path ?: @"";
    if (![p containsString:@"auth_v2"]) {
        if (authish(p))
            logLine([NSString stringWithFormat:@"req %c %@ len=%lu", path, p,
                     (unsigned long)(body ?: req.HTTPBody).length]);
        return;
    }
    NSData *b = body ?: req.HTTPBody;
    char dec[1500];
    decodeBody(b, dec, sizeof(dec));
    logLine([NSString stringWithFormat:@"req path=%c %@ len=%lu :: %s", path, p, (unsigned long)b.length, dec]);
}

static IMP o_ch, o_del, o_plain, o_up, o_upd, o_sess;

static id h_ch(id self, SEL _cmd, NSURLRequest *req, void (^ch)(NSData *, NSURLResponse *, NSError *)) {
    note(req, nil, 'c');
    NSURLRequest *r2 = fixReq(req);
    return ((id (*)(id, SEL, NSURLRequest *, void (^)(NSData *, NSURLResponse *, NSError *)))o_ch)(self, _cmd, r2, ch);
}
static id h_del(id self, SEL _cmd, NSURLRequest *req, id del) {
    note(req, nil, 'd');
    NSURLRequest *r2 = fixReq(req);
    return ((id (*)(id, SEL, NSURLRequest *, id))o_del)(self, _cmd, r2, del);
}
static id h_plain(id self, SEL _cmd, NSURLRequest *req) {
    note(req, nil, 'p');
    NSURLRequest *r2 = fixReq(req);
    return ((id (*)(id, SEL, NSURLRequest *))o_plain)(self, _cmd, r2);
}
static id h_up(id self, SEL _cmd, NSURLRequest *req, NSData *data) {
    note(req, data, 'u');
    NSData *d2 = (req && [req.URL.path containsString:@"auth_v2"]) ? fixData(data) : data;
    return ((id (*)(id, SEL, NSURLRequest *, NSData *))o_up)(self, _cmd, req, d2);
}
static id h_upd(id self, SEL _cmd, NSURLRequest *req, NSData *data, id del) {
    note(req, data, 'U');
    NSData *d2 = (req && [req.URL.path containsString:@"auth_v2"]) ? fixData(data) : data;
    return ((id (*)(id, SEL, NSURLRequest *, NSData *, id))o_upd)(self, _cmd, req, d2, del);
}
static id h_sess(id self, SEL _cmd, NSURLSessionConfiguration *cfg, id del, NSOperationQueue *q) {
    id d = del ? [PGDlg wrap:del] : del;
    return ((id (*)(id, SEL, NSURLSessionConfiguration *, id, NSOperationQueue *))o_sess)(self, _cmd, cfg, d, q);
}

static void swizzle(Class c, SEL sel, IMP repl, IMP *store) {
    Method m = class_getInstanceMethod(c, sel);
    if (!m) { logLine([NSString stringWithFormat:@"missing %@", NSStringFromSelector(sel)]); return; }
    *store = method_getImplementation(m);
    method_setImplementation(m, repl);
}
static void swizzleClass(Class c, SEL sel, IMP repl, IMP *store) {
    Method m = class_getClassMethod(c, sel);
    if (!m) { logLine([NSString stringWithFormat:@"missing cls %@", NSStringFromSelector(sel)]); return; }
    *store = method_getImplementation(m);
    method_setImplementation(m, repl);
}

static void installNetHooks(void) {
    swizzle(NSURLSession.class, @selector(dataTaskWithRequest:completionHandler:), (IMP)h_ch, &o_ch);
    swizzle(NSURLSession.class, @selector(dataTaskWithRequest:delegate:), (IMP)h_del, &o_del);
    swizzle(NSURLSession.class, @selector(dataTaskWithRequest:), (IMP)h_plain, &o_plain);
    swizzle(NSURLSession.class, @selector(uploadTaskWithRequest:fromData:), (IMP)h_up, &o_up);
    swizzle(NSURLSession.class, @selector(uploadTaskWithRequest:fromData:delegate:), (IMP)h_upd, &o_upd);
    swizzleClass(NSURLSession.class, @selector(sessionWithConfiguration:delegate:delegateQueue:), (IMP)h_sess, &o_sess);
    logLine(@"net hooks installed");
}

#pragma mark - il2cpp

static void *findClass(const char *ns, const char *name) {
    void *dom_get = dlsym(RTLD_DEFAULT, "il2cpp_domain_get");
    void *asm_get = dlsym(RTLD_DEFAULT, "il2cpp_domain_get_assemblies");
    void *img_get = dlsym(RTLD_DEFAULT, "il2cpp_assembly_get_image");
    void *cls_from = dlsym(RTLD_DEFAULT, "il2cpp_class_from_name");
    if (!dom_get || !asm_get || !img_get || !cls_from) return NULL;
    void *dom = ((void *(*)(void))dom_get)();
    size_t n = 0;
    void **asms = ((void **(*)(void *, size_t *))asm_get)(dom, &n);
    for (size_t i = 0; i < n; i++) {
        void *img = ((void *(*)(void *))img_get)(asms[i]);
        void *c = ((void *(*)(void *, const char *, const char *))cls_from)(img, ns, name);
        if (c) return c;
    }
    return NULL;
}

static void *findClassAny(const char *name) {
    void *c = findClass("", name);
    if (!c) c = findClass("Photon", name);
    if (!c) c = findClass("Photon.Pun", name);
    if (!c) c = findClass("Photon.Realtime", name);
    return c;
}

static void *methodOn(void *cls, const char *name, int argc) {
    void *mf = dlsym(RTLD_DEFAULT, "il2cpp_class_get_method_from_name");
    void *par = dlsym(RTLD_DEFAULT, "il2cpp_class_get_parent");
    void *c = cls;
    for (int i = 0; i < 10 && c && mf; i++) {
        void *m = ((void *(*)(void *, const char *, int))mf)(c, name, argc);
        if (m) return m;
        c = par ? ((void *(*)(void *))par)(c) : NULL;
    }
    return NULL;
}

static void *gListField;

static void *getList(void) {
    if (!gListField) {
        void *cls = findClass("", "丐丑丟丐丘丏丄丏丙");
        void *fld_from = dlsym(RTLD_DEFAULT, "il2cpp_class_get_field_from_name");
        if (!cls || !fld_from) return NULL;
        gListField = ((void *(*)(void *, const char *))fld_from)(cls, "下不丏丞下三丗与业");
        if (!gListField) return NULL;
    }
    void *fld_static = dlsym(RTLD_DEFAULT, "il2cpp_field_static_get_value");
    if (!fld_static) return NULL;
    void *val = NULL;
    ((void (*)(void *, void *))fld_static)(gListField, &val);
    return val;
}

static void *gCamCls, *gTrCls, *gV3Cls, *gPlCls, *gBoolCls, *gBoundsCls, *gDmgCls, *gTmCls, *gColCls;
static void *gGetMain, *gW2S, *gGetPos, *gInvoke, *gGetTransform, *gRotate3, *gInvPt, *gMGetText;
static void *gPvCls, *gMIsMine, *gGetBounds, *gMIsEnemyTo, *gMIsDead;
static void *gFindAll, *gClsType, *gTypeObj, *gGoCls, *gGoName, *gGoTr, *gZcCls, *gZcField, *gTrParent;
static void *gGoGetComps, *gColTypeObj;
static BOOL gMiscResolved;

static BOOL resolveESP(void) {
    if (gGetMain && gW2S && gGetPos) return YES;
    gCamCls = findClass("UnityEngine", "Camera");
    gTrCls  = findClass("UnityEngine", "Transform");
    gV3Cls  = findClass("UnityEngine", "Vector3");
    gPlCls  = findClass("", "Player_move_c");
    void *mf = dlsym(RTLD_DEFAULT, "il2cpp_class_get_method_from_name");
    gInvoke  = dlsym(RTLD_DEFAULT, "il2cpp_runtime_invoke");
    if (!gCamCls || !gTrCls || !mf || !gInvoke) return NO;
    gGetMain = ((void *(*)(void *, const char *, int))mf)(gCamCls, "get_main", 0);
    gW2S     = ((void *(*)(void *, const char *, int))mf)(gCamCls, "WorldToScreenPoint", 1);
    gGetPos  = ((void *(*)(void *, const char *, int))mf)(gTrCls, "get_position", 0);
    gRotate3 = methodOn(gTrCls, "Rotate", 3);
    gInvPt   = methodOn(gTrCls, "InverseTransformPoint", 1);
    gTrParent = methodOn(gTrCls, "get_parent", 0);
    return (gGetMain && gW2S && gGetPos);
}

static void resolveMisc(void) {
    if (gMiscResolved) return;
    gMiscResolved = YES;
    gBoolCls   = findClass("System", "Boolean");
    gBoundsCls = findClass("UnityEngine", "Bounds");
    gPvCls     = findClassAny("PhotonView");
    gDmgCls    = findClass("", "PlayerDamageable");
    gTmCls     = findClass("UnityEngine", "TextMesh");
    gGoCls     = findClass("UnityEngine", "GameObject");
    gColCls    = findClass("UnityEngine", "Collider");
    gZcCls     = findClass("", "ZombieCreator");
    gClsType   = dlsym(RTLD_DEFAULT, "il2cpp_class_get_type");
    gTypeObj   = dlsym(RTLD_DEFAULT, "il2cpp_type_get_object");
    if (gPvCls) gMIsMine = methodOn(gPvCls, "get_isMine", 0);
    if (gDmgCls) {
        gMIsEnemyTo = methodOn(gDmgCls, "IsEnemyTo", 1);
        gMIsDead    = methodOn(gDmgCls, "IsDead", 0);
    }
    if (gTmCls) gMGetText = methodOn(gTmCls, "get_text", 0);
    void *compCls = findClass("UnityEngine", "Component");
    if (compCls) gGetTransform = methodOn(compCls, "get_transform", 0);
    if (gGoCls) {
        gGoName = methodOn(gGoCls, "get_name", 0);
        gGoTr   = methodOn(gGoCls, "get_transform", 0);
        gGoGetComps = methodOn(gGoCls, "GetComponentsInChildren", 1);
    }
    if (gColCls && gClsType && gTypeObj) {
        void *ty = ((void *(*)(void *))gClsType)(gColCls);
        if (ty) gColTypeObj = ((void *(*)(void *))gTypeObj)(ty);
    }
    if (gZcCls) {
        void *ff = dlsym(RTLD_DEFAULT, "il2cpp_class_get_field_from_name");
        if (ff) gZcField = ((void *(*)(void *, const char *))ff)(gZcCls, "与七不丂丑丟三丟专");
    }
    void *objCls = findClass("UnityEngine", "Object");
    if (objCls) gFindAll = methodOn(objCls, "FindObjectsOfType", 1);
    logLine([NSString stringWithFormat:@"misc go=%p name=%p fa=%p zc=%p gics=%p col=%p",
             gGoCls, gGoName, gFindAll, gZcCls, gGoGetComps, gColTypeObj]);
}

static V3 readV3(void *o) {
    if (o && gV3Cls && *(void **)o == gV3Cls) return *(V3 *)((char *)o + 0x10);
    return o ? *(V3 *)o : (V3){0, 0, 0};
}
static BOOL readBool(void *o) {
    if (!o) return NO;
    if (gBoolCls && *(void **)o == gBoolCls) return *(uint8_t *)((char *)o + 0x10) != 0;
    return *(uint8_t *)o != 0;
}
static void readStr(void *o, char *out, int outsz) {
    out[0] = 0;
    if (!o) return;
    int32_t len = *(int32_t *)((char *)o + 0x10);
    if (len <= 0 || len > 60) return;
    uint16_t *ch = (uint16_t *)((char *)o + 0x14);
    NSString *s = [NSString stringWithCharacters:ch length:(NSUInteger)len];
    const char *u = s.UTF8String;
    if (u) snprintf(out, outsz, "%s", u);
}

static BOOL isMineOf(void *p) {
    if (!gMIsMine) return NO;
    void *pv = *(void **)((char *)p + 0x4D0);
    if (!pv || (gPvCls && *(void **)pv != gPvCls)) return NO;
    void *exc = NULL;
    void *r = ((void *(*)(void *, void *, void **, void **))gInvoke)(gMIsMine, pv, NULL, &exc);
    return (!exc && r) ? readBool(r) : NO;
}

static BOOL boundsOf(void *col, V3 *c, V3 *e) {
    if (!col) return NO;
    if (!gGetBounds) gGetBounds = methodOn(*(void **)col, "get_bounds", 0);
    if (!gGetBounds) return NO;
    void *exc = NULL;
    void *r = ((void *(*)(void *, void *, void **, void **))gInvoke)(gGetBounds, col, NULL, &exc);
    if (!r || exc) return NO;
    float *b = (gBoundsCls && *(void **)r == gBoundsCls) ? (float *)((char *)r + 0x10) : (float *)r;
    c->x = b[0]; c->y = b[1]; c->z = b[2];
    e->x = b[3]; e->y = b[4]; e->z = b[5];
    return (e->y > 0.001f && e->y < 100000.0f);
}

/* union of all child colliders -> full body box */
static BOOL unionBounds(void *go, V3 *c, V3 *e) {
    if (!go || !gGoGetComps || !gColTypeObj) return NO;
    void *ac[1] = { gColTypeObj };
    void *ex = NULL;
    void *arr = ((void *(*)(void *, void *, void **, void **))gInvoke)(gGoGetComps, go, ac, &ex);
    if (!arr || ex) return NO;
    int32_t n = *(int32_t *)((char *)arr + 0x18);
    void **it = (void **)((char *)arr + 0x20);
    if (n <= 0 || n > 32) return NO;
    float minY = 1e9f, maxY = -1e9f, minX = 1e9f, maxX = -1e9f, cx = 0, cz = 0;
    int cnt = 0;
    for (int i = 0; i < n; i++) {
        V3 cc, ee;
        if (!boundsOf(it[i], &cc, &ee)) continue;
        if (cc.y - ee.y < minY) minY = cc.y - ee.y;
        if (cc.y + ee.y > maxY) maxY = cc.y + ee.y;
        if (cc.x - ee.x < minX) minX = cc.x - ee.x;
        if (cc.x + ee.x > maxX) maxX = cc.x + ee.x;
        cx += cc.x; cz += cc.z; cnt++;
    }
    if (cnt == 0) return NO;
    c->x = cx / cnt; c->z = cz / cnt; c->y = (minY + maxY) * 0.5f;
    e->x = (maxX - minX) * 0.5f; e->y = (maxY - minY) * 0.5f; e->z = e->x;
    return YES;
}

/* 0 = unknown, 1 = teammate, 2 = enemy */
static int gTeamOf[64], gDeadOf[64], gMeIdx = -1, gListSz = -1, gRefTick = -9999;
static int gMeHow = 0;
static char gNames[64][48];
static void *gMeTr, *gMeDmg, *gMePlayer;

static void refreshState(void **items, int32_t sz) {
    if (gListSz == sz && (gTick - gRefTick) < 15) return;
    gListSz = sz;
    gRefTick = gTick;

    int newIdx = -1;
    int how = 0;
    void *newTr = NULL, *newDmg = NULL;

    /* 1. Photon isMine */
    for (int i = 0; i < sz && i < 64; i++) {
        void *p = items[i];
        if (!p || (gPlCls && *(void **)p != gPlCls)) continue;
        if (isMineOf(p)) {
            newIdx = i;
            how = 1;
            newTr  = *(void **)((char *)p + 0x488);
            newDmg = *(void **)((char *)p + 0x778);
            break;
        }
    }
    /* 2. campaign: single entry is us */
    if (newIdx < 0 && sz == 1 && items[0] && (!gPlCls || *(void **)items[0] == gPlCls)) {
        newIdx = 0;
        how = 2;
        newTr  = *(void **)((char *)items[0] + 0x488);
        newDmg = *(void **)((char *)items[0] + 0x778);
    }
    /* 3. camera transform's parent chain == player's myPlayerTransform */
    if (newIdx < 0 && sz > 0 && gGetMain && gGetTransform && gTrParent) {
        void *exc = NULL;
        void *cam = ((void *(*)(void *, void *, void **, void **))gInvoke)(gGetMain, NULL, NULL, &exc);
        if (cam && !exc) {
            void *cur = ((void *(*)(void *, void *, void **, void **))gInvoke)(gGetTransform, cam, NULL, &exc);
            for (int lvl = 0; lvl < 8 && cur && newIdx < 0; lvl++) {
                for (int i = 0; i < sz && i < 64; i++) {
                    void *p = items[i];
                    if (!p || (gPlCls && *(void **)p != gPlCls)) continue;
                    if (*(void **)((char *)p + 0x488) == cur) {
                        newIdx = i;
                        how = 3;
                        newTr  = cur;
                        newDmg = *(void **)((char *)p + 0x778);
                        break;
                    }
                }
                if (newIdx >= 0) break;
                void *ex2 = NULL;
                cur = ((void *(*)(void *, void *, void **, void **))gInvoke)(gTrParent, cur, NULL, &ex2);
                if (ex2) break;
            }
        }
    }
    /* 4. nearest transform to camera */
    if (newIdx < 0 && sz > 0 && gGetMain && gGetTransform && gGetPos) {
        void *exc = NULL;
        void *cam = ((void *(*)(void *, void *, void **, void **))gInvoke)(gGetMain, NULL, NULL, &exc);
        if (cam && !exc) {
            void *camTr = ((void *(*)(void *, void *, void **, void **))gInvoke)(gGetTransform, cam, NULL, &exc);
            if (camTr && !exc) {
                void *rp = ((void *(*)(void *, void *, void **, void **))gInvoke)(gGetPos, camTr, NULL, &exc);
                if (rp && !exc) {
                    V3 cp = readV3(rp);
                    float best = 1e30f;
                    int bi = -1;
                    for (int i = 0; i < sz && i < 64; i++) {
                        void *p = items[i];
                        if (!p || (gPlCls && *(void **)p != gPlCls)) continue;
                        void *tr = *(void **)((char *)p + 0x488);
                        if (!tr) continue;
                        void *r2 = ((void *(*)(void *, void *, void **, void **))gInvoke)(gGetPos, tr, NULL, &exc);
                        if (!r2 || exc) { exc = NULL; continue; }
                        V3 pp = readV3(r2);
                        float dx = pp.x - cp.x, dy = pp.y - cp.y, dz = pp.z - cp.z;
                        float d = dx * dx + dy * dy + dz * dz;
                        if (d < best) { best = d; bi = i; }
                    }
                    if (bi >= 0) {
                        newIdx = bi;
                        how = 4;
                        newTr  = *(void **)((char *)items[bi] + 0x488);
                        newDmg = *(void **)((char *)items[bi] + 0x778);
                    }
                }
            }
        }
    }
    if (newIdx >= 0) {
        gMeIdx = newIdx;
        gMeTr = newTr;
        gMeDmg = newDmg;
        gMePlayer = items[newIdx];
        gMeHow = how;
    }

    for (int i = 0; i < sz && i < 64; i++) {
        gTeamOf[i] = 0;
        gDeadOf[i] = 0;
        gNames[i][0] = 0;
        void *p = items[i];
        if (!p || (gPlCls && *(void **)p != gPlCls)) continue;

        if (gMIsDead) {
            void *d = *(void **)((char *)p + 0x778);
            if (d) {
                void *exc = NULL;
                void *r = ((void *(*)(void *, void *, void **, void **))gInvoke)(gMIsDead, d, NULL, &exc);
                if (r && !exc && readBool(r)) gDeadOf[i] = 1;
            }
        }
        if (gMIsEnemyTo && gMeDmg) {
            void *exc = NULL;
            void *a[1] = { p };
            void *r = ((void *(*)(void *, void *, void **, void **))gInvoke)(gMIsEnemyTo, gMeDmg, a, &exc);
            if (r && !exc) gTeamOf[i] = readBool(r) ? 2 : 1;
        }
        if (gMGetText) {
            void *nl = *(void **)((char *)p + 0x4A8);
            if (nl && (!gTmCls || *(void **)nl == gTmCls)) {
                void *exc = NULL;
                void *r = ((void *(*)(void *, void *, void **, void **))gInvoke)(gMGetText, nl, NULL, &exc);
                if (r && !exc) readStr(r, gNames[i], 48);
            }
        }
    }
}

/* Campaign zombies + boss */
static void *gZmbTr[64];
static void *gZmbGo[64];
static int gZmbN, gGoTotal, gZmbScanTick = -9999;
static char gZmbSample[64];
static char gPfNames[12][48];
static int gPfN;

static void addPrefabs(void *zc, int off) {
    void *pl = *(void **)((char *)zc + off);
    if (!pl) return;
    int32_t pn = *(int32_t *)((char *)pl + 0x18);
    void *pa = *(void **)((char *)pl + 0x10);
    if (pn <= 0 || !pa || pn > 64) return;
    void **pit = (void **)((char *)pa + 0x20);
    for (int i = 0; i < pn && gPfN < 12; i++) {
        void *go = pit[i];
        if (!go) continue;
        void *e2 = NULL;
        void *ns = ((void *(*)(void *, void *, void **, void **))gInvoke)(gGoName, go, NULL, &e2);
        if (ns && !e2) readStr(ns, gPfNames[gPfN], 48);
        if (gPfNames[gPfN][0]) gPfN++;
    }
}

static BOOL nameHit(const char *nm) {
    for (int k = 0; k < gPfN; k++) {
        size_t L = strlen(gPfNames[k]);
        if (L > 0 && strncmp(nm, gPfNames[k], L) == 0) return YES;
    }
    for (char *q = nm; q[0] && q[1] && q[2] && q[3]; q++) {
        if ((q[0] == 'b' || q[0] == 'B') && (q[1] == 'o' || q[1] == 'O') && (q[2] == 's' || q[2] == 'S') && (q[3] == 's' || q[3] == 'S')) return YES;
    }
    if (gPfN == 0) {
        for (char *q = nm; q[0] && q[1] && q[2]; q++) {
            if ((q[0] == 'z' || q[0] == 'Z') && (q[1] == 'o' || q[1] == 'O') && (q[2] == 'm' || q[2] == 'M')) return YES;
        }
    }
    return NO;
}

static void refreshZombies(void) {
    if (gTick - gZmbScanTick < 8 && gZmbN > 0) return;
    gZmbScanTick = gTick;
    gZmbN = 0;
    gGoTotal = 0;
    gZmbSample[0] = 0;
    gPfN = 0;
    if (!gFindAll || !gClsType || !gTypeObj || !gGoCls || !gGoName || !gGoTr) return;

    if (gZcCls && gZcField) {
        void *fs = dlsym(RTLD_DEFAULT, "il2cpp_field_static_get_value");
        if (fs) {
            void *zc = NULL;
            ((void (*)(void *, void *))fs)(gZcField, &zc);
            if (zc && *(void **)zc == gZcCls) {
                addPrefabs(zc, 0x88);
                addPrefabs(zc, 0xA0);
            }
        }
    }

    void *ty = ((void *(*)(void *))gClsType)(gGoCls);
    if (!ty) return;
    void *to = ((void *(*)(void *))gTypeObj)(ty);
    if (!to) return;
    void *exc = NULL;
    void *a[1] = { to };
    void *arr = ((void *(*)(void *, void *, void **, void **))gInvoke)(gFindAll, NULL, a, &exc);
    if (!arr || exc) return;
    int32_t n = *(int32_t *)((char *)arr + 0x18);
    gGoTotal = n;
    void **it = (void **)((char *)arr + 0x20);
    if (n > 4000) n = 4000;
    for (int i = 0; i < n && gZmbN < 64; i++) {
        void *go = it[i];
        if (!go) continue;
        void *e2 = NULL;
        void *ns = ((void *(*)(void *, void *, void **, void **))gInvoke)(gGoName, go, NULL, &e2);
        if (!ns || e2) continue;
        char nm[64];
        readStr(ns, nm, sizeof(nm));
        if (!nm[0]) continue;
        if (!nameHit(nm)) continue;

        void *e3 = NULL;
        void *tr = ((void *(*)(void *, void *, void **, void **))gInvoke)(gGoTr, go, NULL, &e3);
        if (!tr || e3) continue;
        if (gTrParent) {
            void *e4 = NULL;
            void *par = ((void *(*)(void *, void *, void **, void **))gInvoke)(gTrParent, tr, NULL, &e4);
            if (par && !e4) continue;
        }
        gZmbGo[gZmbN] = go;
        gZmbTr[gZmbN] = tr;
        gZmbN++;
        if (gZmbN == 1) snprintf(gZmbSample, sizeof(gZmbSample), "%s", nm);
    }
}

static void drawESP(void) {
    gTick++;
    if (!gEsp && !gAim && !gAimz && !gEspz) {
        if (gBoxCount) {
            gBoxCount = 0;
            dispatch_async(dispatch_get_main_queue(), ^{ [gEspView setNeedsDisplay]; });
        }
        return;
    }
    void *att = dlsym(RTLD_DEFAULT, "il2cpp_thread_attach");
    void *dg  = dlsym(RTLD_DEFAULT, "il2cpp_domain_get");
    if (att && dg) ((void *(*)(void *))att)(((void *(*)(void))dg)());

    void *list = getList();
    if (!resolveESP()) return;
    resolveMisc();

    int32_t sz = 0;
    void **items = NULL;
    if (list) {
        sz = *(int32_t *)((char *)list + 0x18);
        void *arr = *(void **)((char *)list + 0x10);
        if (sz > 0 && arr) {
            int32_t cap = *(int32_t *)((char *)arr + 0x18);
            if (cap > 0 && sz > cap) sz = cap;
            if (sz > 64) sz = 64;
            items = (void **)((char *)arr + 0x20);
            refreshState(items, sz);
        }
    }

    BOOL zmbMode = NO;
    int32_t scanN = (items && sz > 0) ? sz : 0;
    if (gAimz || gEspz) {
        refreshZombies();
        if (gZmbN > 0) { zmbMode = YES; scanN = gZmbN; }
    }
    if ((!items || sz <= 0) && !zmbMode) {
        if ((gTick % 30) == 0)
            logLine([NSString stringWithFormat:@"esp none sz=%d zmb=%d go=%d me=%d meTr=%p",
                     sz, gZmbN, gGoTotal, gMeIdx, gMeTr]);
        return;
    }

    BOOL doAim = zmbMode ? gAimz : gAim;
    BOOL doBox = zmbMode ? gEspz : gEsp;

    void *exc = NULL;
    void *cam = ((void *(*)(void *, void *, void **, void **))gInvoke)(gGetMain, NULL, NULL, &exc);
    if (!cam || exc) return;
    if (gCamCls && *(void **)cam != gCamCls) return;

    void *camTr = NULL;
    V3 camPos = { 0, 0, 0 };
    if (gGetTransform) {
        exc = NULL;
        camTr = ((void *(*)(void *, void *, void **, void **))gInvoke)(gGetTransform, cam, NULL, &exc);
        if (exc) camTr = NULL;
    }
    if (camTr) {
        exc = NULL;
        void *rp = ((void *(*)(void *, void *, void **, void **))gInvoke)(gGetPos, camTr, NULL, &exc);
        if (rp && !exc) camPos = readV3(rp);
    }

    CGRect vb = gEspView.bounds;
    CGFloat sc = UIScreen.mainScreen.scale;
    if (sc < 1) sc = 1;
    float cxs = vb.size.width * 0.5f, cys = vb.size.height * 0.5f;
    float fov = vb.size.height * (gFovPct / 100.0f);
    float fov2 = fov * fov;
    CGPoint rc = CGPointMake(vb.size.width - 66, 66);
    const float R_RAD = 55.0f, R_RANGE = 40.0f;

    int n = 0, nEnemy = 0, nDead = 0, nCol = 0;
    float bestD = 1e12f;
    V3 bestPos = { 0, 0, 0 };
    BOOL haveTarget = NO;
    gRadarCount = 0;

    for (int i = 0; i < scanN && (n < 32 || doAim); i++) {
        void *p = NULL;
        void *tr = NULL;
        V3 c, e;
        BOOL haveBounds = NO;
        if (zmbMode) {
            tr = gZmbTr[i];
            if (gZmbGo[i] && unionBounds(gZmbGo[i], &c, &e)) { haveBounds = YES; nCol++; }
        } else {
            if (i == gMeIdx) continue;
            if (gTeamOf[i] == 1) continue;
            if (gDeadOf[i]) { nDead++; continue; }
            if (gTeamOf[i] == 2) nEnemy++;
            p = items[i];
            if (!p || (gPlCls && *(void **)p != gPlCls)) continue;
            tr = *(void **)((char *)p + 0x488);
            void *col = *(void **)((char *)p + 0x1B8);
            if (col && boundsOf(col, &c, &e)) haveBounds = YES;
        }
        if (!tr || (gTrCls && *(void **)tr != gTrCls)) continue;

        float cx = 0, top = 0, bot = 0, wRatio = 0.55f, charH = 1.0f;
        float sxAim = 0, syAim = 0;
        BOOL haveScreen = NO;
        int src = 0;
        if (haveBounds) {
            float topMul = zmbMode ? 1.15f : 1.0f;
            V3 tw = { c.x, c.y + e.y * topMul, c.z };
            V3 bw = { c.x, c.y - e.y, c.z };
            void *at[1] = { &tw }, *ab[1] = { &bw };
            exc = NULL;
            void *st = ((void *(*)(void *, void *, void **, void **))gInvoke)(gW2S, cam, at, &exc);
            if (st && !exc) {
                V3 ts = readV3(st);
                exc = NULL;
                void *sb = ((void *(*)(void *, void *, void **, void **))gInvoke)(gW2S, cam, ab, &exc);
                if (sb && !exc) {
                    V3 bs = readV3(sb);
                    if (ts.z > 0.001f && bs.z > 0.001f) {
                        top = ts.y / sc; bot = bs.y / sc; cx = ts.x / sc;
                        sxAim = ts.x / sc; syAim = vb.size.height - ts.y / sc;
                        haveScreen = YES;
                        float r = e.x / e.y;
                        if (r > 0.15f && r < 1.5f) wRatio = r;
                        charH = e.y * 2.0f;
                        if (charH < 0.01f) charH = 1.0f;
                        src = 3;
                    }
                }
            }
        }
        V3 aimPos = { 0, 0, 0 };
        BOOL haveAim = NO;
        if (src == 3) {
            if (zmbMode) {
                aimPos = c;
                aimPos.y = c.y + e.y * 0.8f;
                haveAim = YES;
                V3 cc = aimPos;
                void *ac[1] = { &cc };
                exc = NULL;
                void *scp = ((void *(*)(void *, void *, void **, void **))gInvoke)(gW2S, cam, ac, &exc);
                if (scp && !exc) {
                    V3 cs = readV3(scp);
                    if (cs.z > 0.001f) { sxAim = cs.x / sc; syAim = vb.size.height - cs.y / sc; }
                }
            } else if (gChest) {
                aimPos = c;
                haveAim = YES;
                V3 cc = c;
                void *ac[1] = { &cc };
                exc = NULL;
                void *scp = ((void *(*)(void *, void *, void **, void **))gInvoke)(gW2S, cam, ac, &exc);
                if (scp && !exc) {
                    V3 cs = readV3(scp);
                    if (cs.z > 0.001f) { sxAim = cs.x / sc; syAim = vb.size.height - cs.y / sc; }
                }
            } else {
                void *hcol = *(void **)((char *)p + 0x1C0);
                V3 hc, he;
                if (hcol && boundsOf(hcol, &hc, &he)) {
                    aimPos = hc;
                    haveAim = YES;
                    V3 hw = { hc.x, hc.y + he.y, hc.z };
                    void *ah[1] = { &hw };
                    exc = NULL;
                    void *sh = ((void *(*)(void *, void *, void **, void **))gInvoke)(gW2S, cam, ah, &exc);
                    if (sh && !exc) {
                        V3 hs = readV3(sh);
                        if (hs.z > 0.001f) {
                            if (hs.y / sc > top) top = hs.y / sc;
                            sxAim = hs.x / sc; syAim = vb.size.height - hs.y / sc;
                        }
                    }
                }
                if (!haveAim) { aimPos.x = c.x; aimPos.y = c.y + e.y; aimPos.z = c.z; haveAim = YES; }
            }
        }
        if (src == 0) {
            exc = NULL;
            void *rf = ((void *(*)(void *, void *, void **, void **))gInvoke)(gGetPos, tr, NULL, &exc);
            if (!rf || exc) continue;
            V3 base = readV3(rf);
            void *a[1] = { &base };
            exc = NULL;
            void *sf = ((void *(*)(void *, void *, void **, void **))gInvoke)(gW2S, cam, a, &exc);
            if (!sf || exc) continue;
            V3 fs = readV3(sf);
            if (fs.z <= 0.001f) continue;
            cx = fs.x / sc; top = fs.y / sc;
            float hh = 1400.0f / fs.z;
            if (hh < 20) hh = 20;
            if (hh > 220) hh = 220;
            bot = top - hh;
            sxAim = cx; syAim = vb.size.height - top;
            haveScreen = YES;
            aimPos = base; haveAim = YES;
        }

        float distM = 0.0f;
        if (haveAim) {
            float dxw = aimPos.x - camPos.x, dyw = aimPos.y - camPos.y, dzw = aimPos.z - camPos.z;
            distM = sqrtf(dxw * dxw + dyw * dyw + dzw * dzw) * 1.9f / charH;
        }

        if (doAim && haveAim && haveScreen) {
            float dx = sxAim - cxs, dy = syAim - cys;
            float d2 = dx * dx + dy * dy;
            if (d2 < fov2 && d2 < bestD) { bestD = d2; bestPos = aimPos; haveTarget = YES; }
        }

        if (gRadar && haveAim && camTr && gInvPt) {
            void *a1[1] = { &aimPos };
            exc = NULL;
            void *lv = ((void *(*)(void *, void *, void **, void **))gInvoke)(gInvPt, camTr, a1, &exc);
            if (lv && !exc) {
                V3 v = readV3(lv);
                float dw = sqrtf(v.x * v.x + v.z * v.z);
                if (dw > 0.0001f && gRadarCount < 32) {
                    float m = distM;
                    float px = rc.x + (v.x / dw) * m * (R_RAD / R_RANGE);
                    float py = rc.y - (v.z / dw) * m * (R_RAD / R_RANGE);
                    float ddx = px - rc.x, ddy = py - rc.y;
                    float dd = sqrtf(ddx * ddx + ddy * ddy);
                    if (dd > R_RAD) { px = rc.x + ddx / dd * R_RAD; py = rc.y + ddy / dd * R_RAD; }
                    gRadarDots[gRadarCount++] = CGPointMake(px, py);
                }
            }
        }

        if (doBox && n < 32) {
            if (top < bot) { float t = top; top = bot; bot = t; }
            float h = top - bot;
            if (h < 12) h = 12;
            float w = h * wRatio;
            gBoxes[n] = CGRectMake(cx - w * 0.5f, vb.size.height - top, w, h);
            char buf[96]; buf[0] = 0;
            if (zmbMode) snprintf(buf, sizeof(buf), "ZOMBIE");
            else if (gEspName && gNames[i][0]) snprintf(buf, sizeof(buf), "%s", gNames[i]);
            if (gEspDist) {
                char db[24];
                snprintf(db, sizeof(db), "%s%.0fm", buf[0] ? " " : "", distM);
                strncat(buf, db, sizeof(buf) - strlen(buf) - 1);
            }
            snprintf(gText[n], sizeof(gText[0]), "%s", buf);
            n++;
        }
    }
    gBoxCount = doBox ? n : 0;

    if (doAim && haveTarget && gRotate3 && gInvPt && camTr && gMeTr) {
        void *a1[1] = { &bestPos };
        exc = NULL;
        void *lv = ((void *(*)(void *, void *, void **, void **))gInvoke)(gInvPt, camTr, a1, &exc);
        if (lv && !exc) {
            V3 v = readV3(lv);
            float yaw   = atan2f(v.z, v.x) * 57.29578f;
            float dist  = sqrtf(v.x * v.x + v.z * v.z);
            float pitch = atan2f(v.y, dist) * 57.29578f;

            float s01 = gSmooth / 100.0f;
            float maxStep = 0.5f + s01 * s01 * 60.0f;

            float dyaw = -(yaw - 90.0f);
            float dpit = -pitch;
            if (dyaw >  maxStep) dyaw =  maxStep;
            if (dyaw < -maxStep) dyaw = -maxStep;
            if (dpit >  maxStep) dpit =  maxStep;
            if (dpit < -maxStep) dpit = -maxStep;

            /* yaw now goes on the camera transform, same as pitch */
            float px = dpit, py = dyaw, pz = 0.0f;
            void *ap[3] = { &px, &py, &pz };
            void *e1 = NULL;
            ((void *(*)(void *, void *, void **, void **))gInvoke)(gRotate3, camTr, ap, &e1);

            /* player transform too, so the model faces the aim */
            float rx = 0.0f, ry = dyaw, rz = 0.0f;
            void *ar[3] = { &rx, &ry, &rz };
            void *e2 = NULL;
            ((void *(*)(void *, void *, void **, void **))gInvoke)(gRotate3, gMeTr, ar, &e2);

            float yaw2 = yaw, pitch2 = pitch;
            exc = NULL;
            void *lv2 = ((void *(*)(void *, void *, void **, void **))gInvoke)(gInvPt, camTr, a1, &exc);
            if (lv2 && !exc) {
                V3 v2 = readV3(lv2);
                yaw2 = atan2f(v2.z, v2.x) * 57.29578f;
                float d2 = sqrtf(v2.x * v2.x + v2.z * v2.z);
                pitch2 = atan2f(v2.y, d2) * 57.29578f;
            }

            void *par1 = NULL, *par2 = NULL;
            if (gTrParent) {
                void *pe = NULL;
                par1 = ((void *(*)(void *, void *, void **, void **))gInvoke)(gTrParent, camTr, NULL, &pe);
                if (pe) par1 = NULL;
                if (par1) {
                    pe = NULL;
                    par2 = ((void *(*)(void *, void *, void **, void **))gInvoke)(gTrParent, par1, NULL, &pe);
                    if (pe) par2 = NULL;
                }
            }

            if (e2) gMeTr = NULL;
            if ((gTick % 30) == 0)
                logLine([NSString stringWithFormat:@"aim z=%d how=%d pitch=%.1f->%.1f yaw=%.1f->%.1f d=%.0f step=%.1f e1=%p e2=%p me=%d meTr=%p cam=%p par=%p par2=%p",
                         zmbMode, gMeHow, pitch, pitch2, yaw, yaw2, sqrtf(bestD), maxStep, e1, e2, gMeIdx, gMeTr, camTr, par1, par2]);
        }
    }

    if ((gTick % 30) == 0)
        logLine([NSString stringWithFormat:@"esp n=%d sz=%d me=%d en=%d dead=%d tgt=%d rad=%d zmb=%d col=%d go=%d meTr=%p nm=%s pf=%s|%s|%s|%s|%s",
                 gBoxCount, scanN, gMeIdx, nEnemy, nDead, haveTarget, gRadarCount, gZmbN, nCol, gGoTotal, gMeTr, gZmbSample,
                 gPfN > 0 ? gPfNames[0] : "-", gPfN > 1 ? gPfNames[1] : "-",
                 gPfN > 2 ? gPfNames[2] : "-", gPfN > 3 ? gPfNames[3] : "-",
                 gPfN > 4 ? gPfNames[4] : "-"]);
    dispatch_async(dispatch_get_main_queue(), ^{ [gEspView setNeedsDisplay]; });
}

#pragma mark - UI

static UIWindowScene *activeScene(void) {
    for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
        if (s.activationState == UISceneActivationStateForegroundActive &&
            [s isKindOfClass:UIWindowScene.class])
            return (UIWindowScene *)s;
    }
    return nil;
}

static void addToggle(CGFloat x, CGFloat y, NSString *title, NSInteger tag, BOOL on) {
    UILabel *l = [[UILabel alloc] initWithFrame:CGRectMake(x, y + 4, 64, 22)];
    l.text = title;
    l.textColor = [UIColor whiteColor];
    l.font = [UIFont systemFontOfSize:12];
    [gPanel addSubview:l];
    UISwitch *sw = [[UISwitch alloc] initWithFrame:CGRectMake(x + 62, y, 51, 31)];
    sw.tag = tag;
    sw.on = on;
    sw.transform = CGAffineTransformMakeScale(0.72, 0.72);
    sw.onTintColor = [UIColor colorWithRed:0.0 green:0.85 blue:0.35 alpha:1.0];
    sw.tintColor = [UIColor colorWithRed:0.9 green:0.2 blue:0.2 alpha:1.0];
    [sw addTarget:gMenuTarget action:@selector(swChanged:) forControlEvents:UIControlEventValueChanged];
    [gPanel addSubview:sw];
}

static UILabel *addSlider(CGFloat y, NSString *title, float minV, float maxV, float val, SEL act) {
    UILabel *l = [[UILabel alloc] initWithFrame:CGRectMake(8, y + 4, 40, 22)];
    l.text = title;
    l.textColor = [UIColor whiteColor];
    l.font = [UIFont systemFontOfSize:12];
    [gPanel addSubview:l];
    UISlider *s = [[UISlider alloc] initWithFrame:CGRectMake(48, y, 170, 31)];
    s.minimumValue = minV;
    s.maximumValue = maxV;
    s.value = val;
    [s addTarget:gMenuTarget action:act forControlEvents:UIControlEventValueChanged];
    [gPanel addSubview:s];
    UILabel *v = [[UILabel alloc] initWithFrame:CGRectMake(222, y + 4, 40, 22)];
    v.text = [NSString stringWithFormat:@"%d", (int)val];
    v.textColor = [UIColor colorWithRed:0.0 green:0.85 blue:0.35 alpha:1.0];
    v.font = [UIFont systemFontOfSize:12];
    [gPanel addSubview:v];
    return v;
}

static int gBuildTries;

static void build(void) {
    UIWindowScene *sc = activeScene();
    if (!sc) {
        if (gBuildTries++ < 60)
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ build(); });
        return;
    }
    gOverlay = [[UIWindow alloc] initWithWindowScene:sc];
    gOverlay.windowLevel = UIWindowLevelAlert + 100;
    gOverlay.backgroundColor = UIColor.clearColor;
    gOverlay.userInteractionEnabled = NO;
    gOverlay.rootViewController = [UIViewController new];
    gOverlay.rootViewController.view.userInteractionEnabled = NO;
    [gOverlay makeKeyAndVisible];

    gEspView = [[ESPView alloc] initWithFrame:gOverlay.bounds];
    gEspView.backgroundColor = UIColor.clearColor;
    gEspView.userInteractionEnabled = NO;
    gEspView.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [gOverlay.rootViewController.view addSubview:gEspView];

    gMenuPos = CGPointMake(10, 40);
    gMenuTarget = [PGM new];
    gMenuWin = [[UIWindow alloc] initWithWindowScene:sc];
    gMenuWin.windowLevel = UIWindowLevelAlert + 101;
    gMenuWin.backgroundColor = UIColor.clearColor;
    gMenuWin.frame = CGRectMake(gMenuPos.x, gMenuPos.y, 44, 44);
    gMenuWin.rootViewController = [UIViewController new];
    gMenuWin.hidden = NO;

    UIButton *m = [UIButton buttonWithType:UIButtonTypeSystem];
    m.frame = CGRectMake(0, 0, 44, 44);
    m.backgroundColor = [UIColor colorWithWhite:0 alpha:0.8];
    [m setTitle:@"M" forState:UIControlStateNormal];
    [m setTitleColor:UIColor.greenColor forState:UIControlStateNormal];
    [m addTarget:gMenuTarget action:@selector(toggle:) forControlEvents:UIControlEventTouchUpInside];
    [gMenuWin.rootViewController.view addSubview:m];
    [m addGestureRecognizer:[[UIPanGestureRecognizer alloc] initWithTarget:gMenuTarget action:@selector(pan:)]];

    gPanel = [[UIView alloc] initWithFrame:CGRectMake(44, 0, 300, 280)];
    gPanel.backgroundColor = [UIColor colorWithWhite:0 alpha:0.85];
    gPanel.hidden = YES;
    [gMenuWin.rootViewController.view addSubview:gPanel];

    addToggle(8,   6, @"ESP",   1, gEsp);
    addToggle(152, 6, @"AIM",   2, gAim);
    addToggle(8,  40, @"LINE",  3, gEspLine);
    addToggle(152, 40, @"CHEST", 4, gChest);
    addToggle(8,  74, @"DIST",  5, gEspDist);
    addToggle(152, 74, @"RADAR", 6, gRadar);
    addToggle(8, 108, @"NAME",  7, gEspName);
    addToggle(152, 108, @"AIMZ", 8, gAimz);
    addToggle(8, 142, @"ESPZ",  9, gEspz);

    gFovVal = addSlider(186, @"FOV", 5, 80, gFovPct, @selector(fovChanged:));
    gSmoVal = addSlider(228, @"SMO", 5, 100, gSmooth, @selector(smoChanged:));
}

__attribute__((constructor)) static void start(void) {
    hookAttest();
    installNetHooks();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ build(); });
    [NSTimer scheduledTimerWithTimeInterval:1.0 / 30.0 repeats:YES block:^(NSTimer *t) { drawESP(); }];
}
