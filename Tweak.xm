/* ============================================================
   彩云天气 Pro 去广告 + 会员解锁
   Bundle: net.colorfulclouds.app.pro   (7.63.4 / build 11)
   设备：iPhone 13 Pro Max / iOS 15.1.1 / rootless + RootHide

   ── 广告 ───────────────────────────────────────────────
   1. 开屏：CYADLaunchViewController 不请求不展示，viewDidAppear 立刻 skipOut
   2. 「我的」页推广行：cellForRow 识别到推广 cell 后，把该 index path
      记进 adRows，heightForRow 里返回 0 —— 行是**真塌陷**，不是隐藏
      （隐藏 contentView 会留一个空 cell，这是历史踩过的坑，别再这么干）
   3. 广告工厂：CYADFactory 不产出实例

   ── 会员 ───────────────────────────────────────────────
   CYUserManager +isVIP/+isSVIP 恒 YES
   CYUser 各类 vip 标志位恒 YES，到期时间拉到 2100，到期文案 2099.12.31

   ── 截图分享 ────────────────────────────────────────────
   仅丢弃 App 进程内的 UIApplicationUserDidTakeScreenshotNotification，
   去掉截屏后的分享面板；不影响系统截图和手动分享。

   ── Frida 侧踩过的三个坑（写 tweak 时同样适用）──────────
   * ObjC 类对象 / ObjC.Method 都是 proxy，**不能挂自定义属性**，
     否则 `cannot set property` 会让整段 hook 静默失效 → 用普通对象记状态
   * 私有 ivar 不能用 KVC 读（valueForKey:），会抛 NSException → abort
   * Interceptor.replace 后再 NativeFunction 调原地址 = 无限递归 → 崩
     正解：method_setImplementation / ObjC.implement 换实现，保留原 IMP 指针
   ============================================================ */

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>

#define CY_LOG(fmt, ...) do { \
    NSLog(@"[CaiyunAdFree] " fmt, ##__VA_ARGS__); \
    CYFileLog([NSString stringWithFormat:fmt, ##__VA_ARGS__]); \
} while (0)

/* 写文件日志到 App 自己的沙箱（/var/mobile/Library/Logs 对 App 不可写） */
static void CYFileLog(NSString *msg) {
    static dispatch_queue_t q;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        q = dispatch_queue_create("com.doimty.caiyunadfree.log", DISPATCH_QUEUE_SERIAL);
    });
    NSString *line = [NSString stringWithFormat:@"%@ %@\n", [NSDate date], msg];
    dispatch_async(q, ^{
        NSString *dir = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                            NSUserDomainMask, YES).firstObject;
        if (!dir.length) return;
        NSString *path = [dir stringByAppendingPathComponent:@"CaiyunAdFree.log"];
        NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
        if (!fh) {
            [line writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:NULL];
        } else {
            [fh seekToEndOfFile];
            [fh writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
            [fh closeFile];
        }
    });
}

/* ------------------------------------------------------------------
   按「类名后缀」找类。
   Swift 类的运行时名是 _TtC17ColorfulCloudsPro24CYConfigureViewController，
   CYFindClass(@"ColorfulCloudsPro.CYConfigureViewController") 找不到它；
   Frida 桥显示的 ColorfulCloudsPro.Xxx 是 demangle 之后的名字。
   所以统一走 class list 扫描，ObjC / Swift 都能命中。
   ------------------------------------------------------------------ */
static Class CYFindClass(NSString *suffix) {
    if (!suffix.length) return Nil;
    int count = objc_getClassList(NULL, 0);
    if (count <= 0) return Nil;
    Class *buf = (Class *)malloc(sizeof(Class) * count);
    if (!buf) return Nil;
    count = objc_getClassList(buf, count);
    Class hit = Nil;
    for (int i = 0; i < count; i++) {
        const char *n = class_getName(buf[i]);
        if (!n) continue;
        NSString *name = [NSString stringWithUTF8String:n];
        if (name.length < suffix.length) continue;
        if ([name hasSuffix:suffix]) { hit = buf[i]; break; }
    }
    free(buf);
    return hit;
}

static const double kFarFuture = 4102444800.0;   /* 2100-01-01 UTC */
static NSString *const kFarDate = @"2099.12.31";

static NSString *CYShortName(NSString *name) {
    if ([name hasPrefix:@"ColorfulCloudsPro."]) {
        return [name substringFromIndex:@"ColorfulCloudsPro.".length];
    }
    return name;
}

/* ---------------- 通用 IMP ---------------- */

/* 底部 tab 精简：didMoveToWindow 钩子会用到，先声明 */
static BOOL CYIsTabTag(NSInteger tag);
static void CYCompactTabBarFromButton(UIView *btn);
static void CYDropChatFromButtonArray(id tbController);
static void CYForceHideChatFlag(id tbController);

static void CYNoop(id self_, SEL _cmd, ...) { (void)self_; (void)_cmd; }
static id CYNil(id self_, SEL _cmd, ...) { (void)self_; (void)_cmd; return nil; }
static BOOL CYYES(id self_, SEL _cmd, ...) { (void)self_; (void)_cmd; return YES; }
static BOOL CYNO(id self_, SEL _cmd, ...) { (void)self_; (void)_cmd; return NO; }
static double CYFar(id self_, SEL _cmd, ...) { (void)self_; (void)_cmd; return kFarFuture; }
static NSString *CYFarDate(id self_, SEL _cmd, ...) { (void)self_; (void)_cmd; return kFarDate; }

static void CYHookInst(Class cls, NSString *selName, IMP imp) {
    if (!cls) return;
    Method m = class_getInstanceMethod(cls, NSSelectorFromString(selName));
    if (!m) { CY_LOG(@"miss -%@ %@", NSStringFromClass(cls), selName); return; }
    method_setImplementation(m, imp);
}

static void CYHookCls(Class cls, NSString *selName, IMP imp) {
    if (!cls) return;
    Method m = class_getClassMethod(cls, NSSelectorFromString(selName));
    if (!m) { CY_LOG(@"miss +%@ %@", NSStringFromClass(cls), selName); return; }
    method_setImplementation(m, imp);
}

/* ---------------- 截图分享面板 ---------------- */

typedef void (*CYPostNotification2IMP)(id, SEL, NSNotificationName, id);
typedef void (*CYPostNotification3IMP)(id, SEL, NSNotificationName, id, NSDictionary *);

static CYPostNotification2IMP CYOriginalPostNotification2;
static CYPostNotification3IMP CYOriginalPostNotification3;

static void CYNotificationPost2(id self_, SEL _cmd, NSNotificationName name, id object) {
    if ([name isEqualToString:UIApplicationUserDidTakeScreenshotNotification]) return;
    CYOriginalPostNotification2(self_, _cmd, name, object);
}

static void CYNotificationPost3(id self_, SEL _cmd, NSNotificationName name,
                                id object, NSDictionary *userInfo) {
    if ([name isEqualToString:UIApplicationUserDidTakeScreenshotNotification]) return;
    CYOriginalPostNotification3(self_, _cmd, name, object, userInfo);
}

static void CYInstallScreenshotShareBlock(void) {
    static BOOL sInstalled = NO;
    if (sInstalled) return;
    sInstalled = YES;

    Class centerClass = [NSNotificationCenter class];
    int installed = 0;

    Method m2 = class_getInstanceMethod(
        centerClass, @selector(postNotificationName:object:));
    if (m2) {
        CYPostNotification2IMP original =
            (CYPostNotification2IMP)method_getImplementation(m2);
        if (original) {
            /* 先发布原 IMP，再暴露 replacement，避免并发通知落入空函数指针。 */
            CYOriginalPostNotification2 = original;
            IMP previous = method_setImplementation(m2, (IMP)CYNotificationPost2);
            if (previous) CYOriginalPostNotification2 = (CYPostNotification2IMP)previous;
            installed++;
        }
    }

    Method m3 = class_getInstanceMethod(
        centerClass, @selector(postNotificationName:object:userInfo:));
    if (m3) {
        CYPostNotification3IMP original =
            (CYPostNotification3IMP)method_getImplementation(m3);
        if (original) {
            /* 先发布原 IMP，再暴露 replacement，避免并发通知落入空函数指针。 */
            CYOriginalPostNotification3 = original;
            IMP previous = method_setImplementation(m3, (IMP)CYNotificationPost3);
            if (previous) CYOriginalPostNotification3 = (CYPostNotification3IMP)previous;
            installed++;
        }
    }

    if (installed == 2) {
        CY_LOG(@"screenshot notification blocked (2/2)");
    } else {
        CY_LOG(@"screenshot notification hook incomplete (%d/2)", installed);
    }
}

/* ---------------- 会员 ---------------- */

static void CYUnlockVIP(void) {
    Class mgr = CYFindClass(@"CYUserManager");
    if (mgr) {
        CYHookCls(mgr, @"isVIP", (IMP)CYYES);
        CYHookCls(mgr, @"isSVIP", (IMP)CYYES);
    }

    Class user = CYFindClass(@"CYUser");
    if (!user) { CY_LOG(@"no CYUser"); return; }

    for (NSString *s in @[@"is_vip", @"isVip_ability", @"isSVip_ability",
                          @"isDoubleVip", @"is_vip_auto_renewal",
                          @"is_svip_auto_renewal", @"has_receive_svip",
                          @"onesvip_is_recharge_vip"]) {
        CYHookInst(user, s, (IMP)CYYES);
    }
    for (NSString *s in @[@"has_open_free_trial", @"is_under_maintenance"]) {
        CYHookInst(user, s, (IMP)CYNO);
    }
    for (NSString *s in @[@"vip_expired_at", @"svip_expired_at",
                          @"onesvip_expires_time", @"onesvip_received_time",
                          @"renew_current_time"]) {
        CYHookInst(user, s, (IMP)CYFar);
    }
    for (NSString *s in @[@"vipExpiredString", @"svipExpiredString",
                          @"format_vipExpiredString"]) {
        CYHookInst(user, s, (IMP)CYFarDate);
    }
    CYHookInst(user, @"isContainsVIPType:", (IMP)CYYES);

    CY_LOG(@"VIP unlocked");
}

/* ---------------- 图层格子 SVIP 角标 ----------------
   图层面板里每个格子的右上角 SVIP 角标来自 CYMapItemToastCellV2 的
   $__lazy_storage_$_svipIcon（UIImageView），由 layout 时按模型字段显隐，
   跟 CYUser.isVIP 没有关系 —— 只改会员判定它照样显示，这就是
   「功能已解锁但角标还在」的原因。会员既然全开，角标一律藏掉。
   ---------------------------------------------------------------- */

static NSArray<NSString *> *CYSvipIconIvarNames(void) {
    return @[@"$__lazy_storage_$_svipIcon", @"svipIcon"];
}

/* 枚举 ivar 找偏移；类/方法对象都是运行时 proxy，状态只能存普通 C 静态变量 */
static BOOL CYFindIvarOffset(Class cls, NSString *name, ptrdiff_t *outOffset,
                             const char **outType) {
    if (!cls || !name.length) return NO;
    unsigned int count = 0;
    Ivar *ivars = class_copyIvarList(cls, &count);
    if (!ivars) return NO;
    BOOL found = NO;
    for (unsigned int i = 0; i < count; i++) {
        const char *n = ivar_getName(ivars[i]);
        if (!n) continue;
        if (strcmp(n, name.UTF8String) == 0) {
            *outOffset = ivar_getOffset(ivars[i]);
            if (outType) *outType = ivar_getTypeEncoding(ivars[i]);
            found = YES;
            break;
        }
    }
    free(ivars);
    return found;
}

static void CYHideSvipBadgeOnCell(id cell) {
    Class cls = object_getClass(cell);
    if (!cls) return;
    static ptrdiff_t offsets[] = {0, 0};
    static BOOL probed = NO;
    static int foundCount = 0;
    static int probeTries = 0;

    if (!probed || !foundCount) {
        if (probeTries > 200) return;   /* 类还没准备好就放弃这一次 */
        probeTries++;
        NSArray *names = CYSvipIconIvarNames();
        foundCount = 0;
        for (int i = 0; i < (int)names.count; i++) {
            ptrdiff_t off = 0;
            if (CYFindIvarOffset(cls, names[i], &off, NULL)) {
                offsets[foundCount] = off;
                foundCount++;
            }
        }
        probed = (foundCount > 0);
    }
    if (!foundCount) return;

    for (int i = 0; i < foundCount; i++) {
        /* ARC 下不能把 uint8_t* 直接转成 __unsafe_unretained id*，
           借由 void* 中转 + 局部非 ARC 指针读写 */
        void *slot = (uint8_t *)(__bridge void *)cell + offsets[i];
        id icon = (__bridge id)(*(void **)slot);
        if (!icon) continue;
        if (![icon isKindOfClass:[UIView class]]) continue;
        UIView *v = (UIView *)icon;
        if (!v.hidden) v.hidden = YES;
        if (v.alpha > 0.0) v.alpha = 0.0;
    }
}

/* 从任意视图沿响应链找 CYTabBarController。
   用类名后缀判断，避免依赖 objc_getClass（Swift 运行时名是 _TtC...）。 */
static id CYFindTabBarControllerFromView(UIView *v) {
    UIResponder *r = v;
    for (int i = 0; i < 32 && r; i++) {
        if ([r isKindOfClass:[UIViewController class]]) {
            NSString *cn = NSStringFromClass(object_getClass(r));
            if ([cn hasSuffix:@"CYTabBarController"]) return r;
        }
        r = [r nextResponder];
    }
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if (![scene isKindOfClass:[UIWindowScene class]]) continue;
        for (UIWindow *w in ((UIWindowScene *)scene).windows) {
            UIViewController *root = w.rootViewController;
            NSString *cn = NSStringFromClass(object_getClass(root));
            if ([cn hasSuffix:@"CYTabBarController"]) return root;
        }
    }
    return nil;
}

/* 早期钩子：只依赖 UIView，不依赖 App 的类，所以在 constructor 里立刻装 —— 
   否则 tab 会先按 4 等分画出来再被纠正，看到的就是「延迟隐藏」。 */
static void CYInstallEarlyHooks(void) {
    static BOOL done = NO;
    if (done) return;
    done = YES;

    Method m = class_getInstanceMethod([UIView class], @selector(didMoveToWindow));
    if (!m) return;    IMP orig = method_getImplementation(m);
    static IMP sOrigDidMove;
    sOrigDidMove = orig;

    method_setImplementation(m, imp_implementationWithBlock(^(UIView *self_) {
        /* 顺序很关键：tab 按钮要先把它从 App 的布局数组里摘掉，
           再走原 didMoveToWindow —— 这样 App 自己的第一次布局就按 3 项算，
           不会出现「先画 4 等分再纠正」的延迟。 */
        if ([self_ isKindOfClass:[UIButton class]] && CYIsTabTag(self_.tag)) {
            id tb = CYFindTabBarControllerFromView(self_);
            if (tb) {
                CYForceHideChatFlag(tb);
                CYDropChatFromButtonArray(tb);
            }
            ((void (*)(id, SEL))sOrigDidMove)(self_, @selector(didMoveToWindow));
            CYCompactTabBarFromButton(self_);
            return;
        }

        ((void (*)(id, SEL))sOrigDidMove)(self_, @selector(didMoveToWindow));

        /* SVIP 角标：按类名后缀判断，早期类可能还没注册也能命中 */
        NSString *cn = NSStringFromClass(object_getClass(self_));
        if ([cn hasSuffix:@"CYMapItemToastCellV2"]) CYHideSvipBadgeOnCell(self_);
    }));
    CY_LOG(@"hook didMoveToWindow (early)");
}

static void CYHookSvipBadges(void) {
    Class cellCls = CYFindClass(@"CYMapItemToastCellV2");
    if (!cellCls) { CY_LOG(@"no CYMapItemToastCellV2"); return; }

    /* didMoveToWindow 已在早期钩子里装好，这里只补 SVIP 角标的定时兜底 */

    /* 2. 定时兜底：cell 复用会重置 hidden */
    dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0,
                                                     dispatch_get_main_queue());
    dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 400ull * NSEC_PER_MSEC),
                              400ull * NSEC_PER_MSEC, 100ull * NSEC_PER_MSEC);
    dispatch_source_set_event_handler(timer, ^{
        Class c = cellCls;
        if (!c) return;
        unsigned int count = 0;
        /* 用 objc_getClassList 太贵，这里只处理当前窗口里的 collectionView */
        for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
            if (![scene isKindOfClass:[UIWindowScene class]]) continue;
            for (UIWindow *w in ((UIWindowScene *)scene).windows) {
                if (w.hidden) continue;
                NSMutableArray *stack = [NSMutableArray arrayWithObject:w];
                while (stack.count) {
                    UIView *v = stack.lastObject;
                    [stack removeLastObject];
                    if (object_getClass(v) == c) CYHideSvipBadgeOnCell(v);
                    [stack addObjectsFromArray:v.subviews];
                }
            }
        }
        (void)count;
    });
    dispatch_resume(timer);
    CY_LOG(@"badge timer armed");
}

/* ---------------- 推广行：高度归零 ---------------- */

/* 需要塌陷的 cell 类名 */
static BOOL CYIsPromoCell(NSString *shortName) {
    return [shortName isEqualToString:@"CYConfigActivityCell"];
}

/* 已知推广行的 "section:row" */
static NSMutableSet<NSString *> *PromoRows(void) {
    static NSMutableSet *set;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ set = [NSMutableSet set]; });
    return set;
}

static NSString *CYKey(NSInteger sec, NSInteger row) {
    return [NSString stringWithFormat:@"%ld:%ld", (long)sec, (long)row];
}

/* 触发 reload 的那张 table 直接由 cellForRow 传进来 —— 不需要遍历窗口树
   （UIApplication.windows 在 iOS 15 起 deprecated，-Werror 会直接编译失败） */
static void CYReloadTable(UITableView *tv) {
    static BOOL pending = NO;
    if (!tv || pending) return;
    pending = YES;
    __weak UITableView *weakTV = tv;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.08 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        pending = NO;
        UITableView *strong = weakTV;
        if (strong) {
            [strong reloadData];
            CY_LOG(@"reload promo table");
        }
    });
}

static void CYHookPromoRows(void) {
    Class vc = CYFindClass(@"CYConfigureViewController");
    if (!vc) { CY_LOG(@"no CYConfigureViewController"); return; }

    /* heightForRow：命中推广行返回 0 —— 这是「不留空 cell」的关键 */
    Method hm = class_getInstanceMethod(vc, @selector(tableView:heightForRowAtIndexPath:));
    if (hm) {
        double (*orig)(id, SEL, UITableView *, NSIndexPath *) =
            (double (*)(id, SEL, UITableView *, NSIndexPath *))method_getImplementation(hm);
        IMP imp = imp_implementationWithBlock(^double(id self_, UITableView *tv, NSIndexPath *ip) {
            NSString *k = CYKey(ip.section, ip.row);
            if ([PromoRows() containsObject:k]) return 0.0;
            return orig(self_, @selector(tableView:heightForRowAtIndexPath:), tv, ip);
        });
        method_setImplementation(hm, imp);
        CY_LOG(@"hook heightForRow");
    }

    /* cellForRow：识别推广 cell，记 index path，触发一次 reload */
    Method cm = class_getInstanceMethod(vc, @selector(tableView:cellForRowAtIndexPath:));
    if (cm) {
        UITableViewCell *(*orig)(id, SEL, UITableView *, NSIndexPath *) =
            (UITableViewCell *(*)(id, SEL, UITableView *, NSIndexPath *))method_getImplementation(cm);
        IMP imp = imp_implementationWithBlock(^UITableViewCell *(id self_, UITableView *tv, NSIndexPath *ip) {
            UITableViewCell *cell = orig(self_, @selector(tableView:cellForRowAtIndexPath:), tv, ip);
            if (!cell) return cell;
            if (!CYIsPromoCell(CYShortName(NSStringFromClass([cell class])))) return cell;
            /* 内容也藏掉，防止高度归零后仍绘制 */
            cell.contentView.hidden = YES;
            NSString *k = CYKey(ip.section, ip.row);
            if (![PromoRows() containsObject:k]) {
                [PromoRows() addObject:k];
                CY_LOG(@"promo row marked: %@", k);
                CYReloadTable(tv);
            }
            return cell;
        });
        method_setImplementation(cm, imp);
        CY_LOG(@"hook cellForRow");
    }
}

/* ---------------- 底部 TabBar：精简掉「小助手」 ----------------
   底部栏是 CYTabBarController 自绘的，4 个 CYButton 平铺在 bottomBarView 里，
   tag 固定为 100/101/103/104（102「发现」被 isShowFound=0 关掉了）。
   不能 removeFromSuperview：CYButton 的自定义清理里有阻塞，会卡死主线程。
   所以只 hidden + alpha=0 + 关交互，再把剩下 3 个均分重排吃掉空位。
   （isShowChat 开关只改状态不重建按钮，refreshShowChat 会同步等网络，别调用。）
   ---------------------------------------------------------------- */

#define CY_TAB_TAG_WEATHER 100
#define CY_TAB_TAG_MAP     101
#define CY_TAB_TAG_CHAT    103
#define CY_TAB_TAG_MINE    104

static void CYWalkViews(UIView *root, void (^blk)(UIView *)) {
    if (!root) return;
    blk(root);
    for (UIView *sub in root.subviews) CYWalkViews(sub, blk);
}

static BOOL CYIsTabTag(NSInteger tag) {
    return tag == CY_TAB_TAG_WEATHER || tag == CY_TAB_TAG_MAP
        || tag == CY_TAB_TAG_CHAT || tag == CY_TAB_TAG_MINE;
}

/* 直接从 ivar 读 bottomBarView —— 它不在 tabBarController.view 的子树里
   （tb.view 只有一个隐藏的 UITabBar，底部栏是另挂的一个 UIView） */
static UIView *CYBottomBarView(id self_) {
    if (!self_) return nil;
    Class cls = object_getClass(self_);
    Ivar iv = class_getInstanceVariable(cls, "_bottomBarView");
    if (!iv) { CY_LOG(@"tab: no _bottomBarView ivar on %@", NSStringFromClass(cls)); return nil; }
    ptrdiff_t off = ivar_getOffset(iv);
    void *slot = (uint8_t *)(__bridge void *)self_ + off;
    id v = (__bridge id)(*(void **)slot);
    if (![v isKindOfClass:[UIView class]]) { CY_LOG(@"tab: _bottomBarView not UIView"); return nil; }
    return (UIView *)v;
}

/* 按钮内部重排：CYButton 的图标/文字是手动摆 frame 的（不是 Auto Layout），
   只改外面按钮的 frame，内部图标仍停在按旧宽度算出的居中位置 → 看起来偏左。
   所以按「label 的宽度」算出参考宽度，把图标和红点整体平移，label 拉满新宽度。 */
static void CYRelayoutTabButton(UIButton *btn) {
    if (!btn) return;
    CGFloat W = btn.bounds.size.width;
    if (W < 1.0) return;

    UILabel *label = nil;
    for (UIView *sub in btn.subviews) {
        if ([sub isKindOfClass:[UILabel class]]) { label = (UILabel *)sub; break; }
    }
    if (!label) {
        /* 没有文字就当普通按钮，用当前宽度居中图标即可 */
        for (UIView *sub in btn.subviews) {
            if (![sub isKindOfClass:[UIImageView class]]) continue;
            CGRect f = sub.frame;
            CGFloat nx = (W - f.size.width) / 2.0;
            if (fabs(f.origin.x - nx) > 0.5) sub.frame = CGRectMake(nx, f.origin.y, f.size.width, f.size.height);
        }
        return;
    }

    CGFloat refW = label.frame.size.width;
    if (refW < 1.0) refW = W;
    CGFloat deltaX = (W - refW) / 2.0;

    for (UIView *sub in btn.subviews) {
        CGRect f = sub.frame;
        if (sub == label) {
            if (fabs(f.origin.x) > 0.5 || fabs(f.size.width - W) > 0.5) {
                sub.frame = CGRectMake(0, f.origin.y, W, f.size.height);
            }
        } else {
            /* 图标、红点等：整体跟着按钮宽度变化平移 */
            if (fabs(deltaX) > 0.5) {
                sub.frame = CGRectMake(f.origin.x + deltaX, f.origin.y, f.size.width, f.size.height);
            }
        }
    }
}

/* 从一个 tab 按钮直接上溯到它的容器，做隐藏 + 重排。
   不依赖 CYTabBarController 实例、不依赖窗口遍历 —— 按钮自己上屏时就会调。 */
static void CYCompactTabBarFromButton(UIView *btn) {
    if (!btn) return;
    UIView *container = btn.superview;
    if (!container) return;

    UIButton *chatBtn = nil;
    NSMutableArray<UIButton *> *keep = [NSMutableArray array];
    for (UIView *sub in container.subviews) {
        if (!CYIsTabTag(sub.tag)) continue;
        if (![sub isKindOfClass:[UIButton class]]) continue;
        UIButton *b = (UIButton *)sub;
        if (b.tag == CY_TAB_TAG_CHAT) chatBtn = b;
        else [keep addObject:b];
    }
    if (keep.count < 2) {
        CY_LOG(@"tab: keep=%lu (skip)", (unsigned long)keep.count);
        return;
    }

    /* 按 tag 排序，保证 天气(100) / 降水图(101) / 我的(104) 的顺序与 subviews 顺序无关 */
    [keep sortUsingComparator:^NSComparisonResult(UIButton *a, UIButton *b) {
        if (a.tag < b.tag) return NSOrderedAscending;
        if (a.tag > b.tag) return NSOrderedDescending;
        return NSOrderedSame;
    }];

    /* 藏「小助手」：不能 removeFromSuperview（CYButton 自定义清理会阻塞主线程） */
    if (chatBtn && (!chatBtn.hidden || chatBtn.alpha > 0.0 || chatBtn.frame.size.width > 0.5)) {
        chatBtn.hidden = YES;
        chatBtn.alpha = 0.0;
        chatBtn.userInteractionEnabled = NO;
        chatBtn.frame = CGRectMake(0, 0, 0, 0);
        CY_LOG(@"tab: hide 小助手");
    }

    CGFloat totalW = container.bounds.size.width;
    if (totalW < 1.0) { CY_LOG(@"tab: width=%.1f", totalW); return; }
    CGFloat cellW = totalW / keep.count;

    BOOL needRelayout = NO;
    CGFloat expectX = 0;
    for (UIButton *b in keep) {
        if (fabs(b.frame.origin.x - expectX) > 0.5 ||
            fabs(b.frame.size.width - cellW) > 0.5) { needRelayout = YES; break; }
        /* 外面位置对了，但内部图标/文字还按旧宽度摆也要修 */
        UILabel *lbl = nil;
        for (UIView *s in b.subviews) if ([s isKindOfClass:[UILabel class]]) { lbl = (UILabel *)s; break; }
        if (lbl && fabs(lbl.frame.size.width - cellW) > 0.5) { needRelayout = YES; break; }
        expectX += cellW;
    }
    if (!needRelayout) return;

    CGFloat x = 0;
    for (UIButton *b in keep) {
        CGRect f = b.frame;
        b.frame = CGRectMake(x, f.origin.y, cellW, f.size.height);
        CYRelayoutTabButton(b);
        x += cellW;
    }
    CY_LOG(@"tab: reflow %lu -> %.1f each", (unsigned long)keep.count, cellW);
}

/* 兼容旧签名：传 controller 时先取 _bottomBarView */
static void CYCompactTabBar(id self_) {
    UIView *container = CYBottomBarView(self_);
    if (container) {
        for (UIView *sub in container.subviews) {
            if (CYIsTabTag(sub.tag)) { CYCompactTabBarFromButton(sub); return; }
        }
    }
    CY_LOG(@"tab: no container");
}

/* 把「小助手」从 bottomButtonArray 里摘掉 —— 这是自适应的关键：
   底部栏按这个数组的 count 均分宽度，数组变 3 项，App 自己就算出 428/3，
   不需要我们在外面跟它对冲（之前反复 reflow 就是两边互相覆盖）。
   只操作数组 + hidden，绝不 removeFromSuperview（CYButton 清理会阻塞主线程）。 */
static void CYDropChatFromButtonArray(id tbController) {
    if (!tbController) return;
    Class cls = object_getClass(tbController);
    Ivar iv = class_getInstanceVariable(cls, "_bottomButtonArray");
    if (!iv) { CY_LOG(@"tab: no _bottomButtonArray"); return; }

    ptrdiff_t off = ivar_getOffset(iv);
    void *slot = (uint8_t *)(__bridge void *)tbController + off;
    id raw = (__bridge id)(*(void **)slot);
    if (![raw isKindOfClass:[NSMutableArray class]]) { CY_LOG(@"tab: array not mutable"); return; }

    __unsafe_unretained NSMutableArray *arr = (NSMutableArray *)raw;
    BOOL removed = NO;
    for (NSInteger i = (NSInteger)arr.count - 1; i >= 0; i--) {
        id item = arr[(NSUInteger)i];
        if (![item isKindOfClass:[UIView class]]) continue;
        UIView *v = (UIView *)item;
        if (v.tag != CY_TAB_TAG_CHAT) continue;
        v.hidden = YES;
        v.alpha = 0.0;
        v.userInteractionEnabled = NO;
        v.frame = CGRectMake(0, 0, 0, 0);
        [arr removeObjectAtIndex:(NSUInteger)i];
        removed = YES;
        CY_LOG(@"tab: dropped from array, now=%lu", (unsigned long)arr.count);
    }
    if (removed) {
        UIView *container = CYBottomBarView(tbController);
        if (container) {
            [container setNeedsLayout];
            [container layoutIfNeeded];
        }
    }
}

/* 从 ivar 读 isShowChat 并置 0，避免 App 刷新时把小助手加回来 */
static void CYForceHideChatFlag(id tbController) {
    if (!tbController) return;
    Class cls = object_getClass(tbController);
    Ivar iv = class_getInstanceVariable(cls, "_isShowChat");
    if (!iv) return;
    BOOL *p = (BOOL *)((uint8_t *)(__bridge void *)tbController + ivar_getOffset(iv));
    if (*p) {
        *p = NO;
        CY_LOG(@"tab: isShowChat -> NO");
    }
}

static void CYHookTabBar(void) {
    /* 幂等保护：这个方法会被两条路径调用（轮询 + CYInstall）。
       重复 hook 会把 static 保存的原 IMP 覆盖成「我们自己的包装函数」，
       包装函数再调它自己 → 无限递归 → 栈溢出崩溃。 */
    static BOOL sTabBarHooked = NO;
    Class tbCls = CYFindClass(@"CYTabBarController");
    if (!tbCls) { CY_LOG(@"no CYTabBarController"); return; }
    /* 必须先确认类存在再置位；否则会员类先触发 CYInstall 时，
       后续等 CYTabBarController 的回调会被这里永久跳过。 */
    if (sTabBarHooked) { CY_LOG(@"tabbar already hooked (skip)"); return; }
    sTabBarHooked = YES;

    /* 1. 每个 tab 按钮自己的 layoutSubviews 之后纠正 —— 这样每次布局我的写入都是最后一次，
          不会出现「App 改回去 → 我再改 → 闪烁」的对冲。 */
    Class btnCls = CYFindClass(@"CYButton");
    if (btnCls) {
        Method bm = class_getInstanceMethod(btnCls, @selector(layoutSubviews));
        if (bm) {
            IMP origBtn = method_getImplementation(bm);
            static IMP sOrigBtnLayout;
            sOrigBtnLayout = origBtn;
            method_setImplementation(bm, imp_implementationWithBlock(^(UIButton *self_) {
                ((void (*)(id, SEL))sOrigBtnLayout)(self_, @selector(layoutSubviews));
                if (CYIsTabTag(self_.tag)) CYCompactTabBarFromButton(self_);
            }));
            CY_LOG(@"hook CYButton layoutSubviews");
        }
    }

    /* 2. 控制器的布局 / 刷新入口：顺便摘掉数组里的那一项（让 App 自己按 3 项排） */
    NSArray<NSString *> *entrySels = @[@"viewDidLayoutSubviews",
                                       @"refreshBottomView",
                                       @"refreshSystemBottomView",
                                       @"refreshGlassBottomView"];
    for (NSString *name in entrySels) {
        SEL sel = NSSelectorFromString(name);
        Method m = class_getInstanceMethod(tbCls, sel);
        if (!m) continue;
        IMP orig = method_getImplementation(m);
        /* 每个 sel 需要独立的 static 槽位 */
        static IMP sOrig[4];
        NSUInteger idx = (NSUInteger)[entrySels indexOfObject:name];
        if (idx >= 4) continue;
        sOrig[idx] = orig;
        IMP newImp = imp_implementationWithBlock(^(UIViewController *self_) {
            /* 先摘数组、再让 App 自己布局 —— 它算出来的就是 3 等分，无需事后纠正 */
            CYForceHideChatFlag(self_);
            CYDropChatFromButtonArray(self_);
            ((void (*)(id, SEL))sOrig[idx])(self_, sel);
            CYCompactTabBar(self_);
        });
        method_setImplementation(m, newImp);
        CY_LOG(@"hook %@", name);
    }

    /* 3. hook 装好后主动触发一次重建：
         如果 App 已经抢在我们前面用 4 项建好了底部栏，这里让它按 3 项重算。
         不等到用户点 tab，也不靠定时器反复冲刷。 */
    dispatch_async(dispatch_get_main_queue(), ^{
        for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
            if (![scene isKindOfClass:[UIWindowScene class]]) continue;
            for (UIWindow *w in ((UIWindowScene *)scene).windows) {
                UIViewController *root = w.rootViewController;
                if (object_getClass(root) != tbCls) continue;
                CYForceHideChatFlag(root);
                CYDropChatFromButtonArray(root);
                /* 让 App 自己重建底部栏（此时数组已是 3 项） */
                SEL refresh = NSSelectorFromString(@"refreshBottomView");
                if ([root respondsToSelector:refresh]) {
                    ((void (*)(id, SEL))objc_msgSend)(root, refresh);
                    CY_LOG(@"tab: forced refreshBottomView");
                }
                CYCompactTabBar(root);
            }
        }
    });
    CY_LOG(@"tabbar hooks ready");
}

/* ---------------- 开屏广告 ---------------- */

static void CYSplashDidAppear(id self_, SEL _cmd, BOOL animated) {
    (void)animated; (void)_cmd;
    SEL skip = NSSelectorFromString(@"skipOut");
    if ([self_ respondsToSelector:skip]) {
        ((void (*)(id, SEL))objc_msgSend)(self_, skip);
        CY_LOG(@"splash skipOut");
    }
}

static void CYBlockSplash(void) {
    Class vc = CYFindClass(@"CYADLaunchViewController");
    if (!vc) { CY_LOG(@"no CYADLaunchViewController"); return; }

    for (NSString *s in @[@"loadADInfoWithIsHot:hotArray:",
                          @"requestADInfoWithIsHot:hotArray:",
                          @"loadADwithDict:isHot:",
                          @"showSuccessWithAD:onView:",
                          @"showFailWithAD:desc:",
                          @"preloadAD:completion:",
                          @"p_removeADViewAfterShowAD"]) {
        CYHookInst(vc, s, (IMP)CYNoop);
    }
    CYHookInst(vc, @"viewDidAppear:", (IMP)CYSplashDidAppear);
    CY_LOG(@"splash blocked");
}

/* ---------------- 广告工厂 ---------------- */

static void CYBlockAdFactory(void) {
    Class c = CYFindClass(@"CYADFactory");
    if (!c) { CY_LOG(@"no CYADFactory"); return; }
    CYHookCls(c, @"initWithType:delegate:", (IMP)CYNil);
    CYHookCls(c, @"initCaiYunWithModel:delegate:", (IMP)CYNil);
    CY_LOG(@"ad factory blocked");
}

/* ---------------- 入口 ---------------- */

static void CYInstall(void) {
    /* 幂等保护：轮询与 CYInstall 可能都触发到这里 */
    static BOOL sInstalled = NO;
    if (sInstalled) { CY_LOG(@"install skipped (already done)"); return; }
    sInstalled = YES;

    CY_LOG(@"---- install begin (v1.4.0) ----");
    Class mgr = CYFindClass(@"CYUserManager");
    Class user = CYFindClass(@"CYUser");
    Class vc0 = CYFindClass(@"CYConfigureViewController");
    Class splash = CYFindClass(@"CYADLaunchViewController");
    Class fac = CYFindClass(@"CYADFactory");
    CY_LOG(@"class probe: manager=%@ user=%@ vc=%@ splash=%@ factory=%@",
           mgr ? @"Y" : @"N", user ? @"Y" : @"N", vc0 ? @"Y" : @"N",
           splash ? @"Y" : @"N", fac ? @"Y" : @"N");

    CYUnlockVIP();
    CYHookSvipBadges();
    CYHookPromoRows();
    CYHookTabBar();
    CYBlockSplash();
    CYBlockAdFactory();
    CY_LOG(@"---- install done ----");
}

/* 轮询等某个类注册，一出现立刻回调 —— 比固定 dispatch_after 早得多。
   日志实测过：底部栏在 App 启动早期就建好了，固定 0.15s 常常赶不及
   （hook 装完时「小助手」已经按 4 等分画完，这就是残留的延迟感）。 */
static void CYWaitForClass(NSString *suffix, void (^onReady)(Class), int triesLeft) {
    if (triesLeft <= 0) {
        CY_LOG(@"waitTimeout %@", suffix);
        return;
    }
    Class found = CYFindClass(suffix);
    if (found) {
        onReady(found);
        return;
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4ull * NSEC_PER_MSEC)),
                   dispatch_get_main_queue(), ^{
        CYWaitForClass(suffix, onReady, triesLeft - 1);
    });
}

__attribute__((constructor))
static void CaiyunAdFreeInit(void) {
    @autoreleasepool {
        /* 截图通知只依赖 Foundation，最优先安装；失败不影响后续 hook。 */
        @try { CYInstallScreenshotShareBlock(); }
        @catch (NSException *e) { CY_LOG(@"screenshot hook failed: %@", e); }

        /* 第一步：立刻装 UIView didMoveToWindow（只依赖 UIKit，第一帧之前生效） */
        @try { CYInstallEarlyHooks(); }
        @catch (NSException *e) { CY_LOG(@"early hooks failed: %@", e); }

        /* 第二步：tab 栏优先 —— 类一注册就 hook，抢在它建按钮之前。
           4ms × 750 ≈ 3 秒上限，够覆盖 App 冷启动。 */
        CYWaitForClass(@"CYTabBarController", ^(Class cls) {
            (void)cls;
            @try { CYHookTabBar(); }
            @catch (NSException *e) { CY_LOG(@"tabbar hook failed: %@", e); }
        }, 750);

        /* 第三步：其余需要 App 类的 hook（会员 / 广告 / 表格），同样轮询 */
        CYWaitForClass(@"CYUserManager", ^(Class cls) {
            (void)cls;
            @try { CYInstall(); }
            @catch (NSException *e) { CY_LOG(@"install failed: %@", e); }
        }, 750);
    }
}

