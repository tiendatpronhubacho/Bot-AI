// OWNGATE.dylib — license gate cho app iOS (plan C: gate của bạn, không phụ thuộc ai)
//
// Nguyên tắc:
//  • Không hardcode domain / public key trong binary → đọc OWNGateConfig.json
//    trong bundle. Đổi domain, đổi key, đổi hạn mức = chỉ sửa file config.
//  • Không bind theo hash binary (vá app xong hash đổi thì tự bắn chân).
//    Bind theo: app_id (config) + bundle_id (Info.plist) + device_id (IDFV).
//  • Server trả {approved, issued_at, expires_at, nonce, signature}; client verify
//    chữ ký bằng public key nhúng trong config, nonce phải khớp request.
//  • Offline: dùng session cache (Keychain) tới hạn expires_at.
//
// Ký hợp đồng (SERVER PHẢI KÝ ĐÚNG CHUỖI NÀY):
//    msg = "OWNGATEv1\n" + app_id + "\n" + device_id + "\n" + issued_at
//          + "\n" + expires_at + "\n" + nonce
//    • ES256    : ECDSA P-256 SHA-256, signature = raw r||s (64 byte, WebCrypto) base64
//    • Ed25519  : 64 byte base64
//
// Build: xem .github/workflows/build-owngate.yml (clang -dynamiclib arm64 + ldid)

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>

static NSString *const kOWGConfigResource = @"OWNGateConfig";
static NSString *const kOWGKeychainService = @"com.owngate.license";
static NSString *const kOWGNotifyStatus = @"OWNGateStatusChanged";
static NSString *const kOWGCanonPrefix = @"OWNGATEv1";

#define OWGLog(fmt, ...) NSLog(@"[OWNGATE] " fmt, ##__VA_ARGS__)

#pragma mark - config

static NSDictionary *OWGConfig(void) {
    static NSDictionary *cfg = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSBundle *b = [NSBundle mainBundle];
        NSString *p = [b pathForResource:kOWGConfigResource ofType:@"json"];
        if (!p) p = [b pathForResource:kOWGConfigResource ofType:@"plist"];
        if (!p) {
            OWGLog(@"không thấy %@.json trong bundle", kOWGConfigResource);
            cfg = @{};
            return;
        }
        NSError *err = nil;
        NSData *data = [NSData dataWithContentsOfFile:p options:0 error:&err];
        if (!data) {
            OWGLog(@"đọc config lỗi: %@", err.localizedDescription);
            cfg = @{};
            return;
        }
        id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:&err];
        if (![obj isKindOfClass:NSDictionary.class]) {
            // thử plist nếu file là plist
            obj = [NSPropertyListSerialization propertyListWithData:data
                                                            options:0
                                                             format:NULL
                                                              error:&err];
        }
        cfg = [obj isKindOfClass:NSDictionary.class] ? obj : @{};
        OWGLog(@"v%@ · app_id=%@ · mode=%@ · alg=%@",
               cfg[@"schema"] ?: @"?", cfg[@"app_id"] ?: @"?",
               cfg[@"mode"] ?: @"enforce", cfg[@"alg"] ?: @"ES256");
    });
    return cfg;
}

static NSString *OWGCfgString(NSString *key, NSString *fallback) {
    id v = OWGConfig()[key];
    return [v isKindOfClass:NSString.class] ? v : fallback;
}

static BOOL OWGCfgBool(NSString *key, BOOL fallback) {
    id v = OWGConfig()[key];
    return [v isKindOfClass:NSNumber.class] ? [v boolValue] : fallback;
}

static BOOL OWGEnforce(void) {
    return ![OWGCfgString(@"mode", @"enforce") isEqualToString:@"audit"];
}

#pragma mark - keychain

static NSString *OWGKeychainGet(NSString *account) {
    if (!account.length) return nil;
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kOWGKeychainService,
        (__bridge id)kSecAttrAccount: account,
        (__bridge id)kSecReturnData: @YES,
        (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne,
    };
    CFTypeRef out = NULL;
    OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)query, &out);
    if (st != errSecSuccess || !out) return nil;
    NSData *data = (__bridge_transfer NSData *)out;
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
}

static BOOL OWGKeychainSet(NSString *account, NSString *value) {
    if (!account.length) return NO;
    NSData *data = [(value ?: @"") dataUsingEncoding:NSUTF8StringEncoding];
    NSDictionary *base = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kOWGKeychainService,
        (__bridge id)kSecAttrAccount: account,
    };
    OSStatus st = SecItemUpdate((__bridge CFDictionaryRef)base,
                                (__bridge CFDictionaryRef)@{ (__bridge id)kSecValueData: data });
    if (st == errSecItemNotFound) {
        NSMutableDictionary *add = [base mutableCopy];
        add[(__bridge id)kSecValueData] = data;
        add[(__bridge id)kSecAttrAccessible] =
            (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
        st = SecItemAdd((__bridge CFDictionaryRef)add, NULL);
    }
    if (st != errSecSuccess) OWGLog(@"keychain set %@ lỗi %d", account, (int)st);
    return st == errSecSuccess;
}

static void OWGKeychainDelete(NSString *account) {
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kOWGKeychainService,
        (__bridge id)kSecAttrAccount: account,
    };
    SecItemDelete((__bridge CFDictionaryRef)query);
}

#pragma mark - device / nonce

static NSString *OWGDeviceID(void) {
    static NSString *dev = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSString *saved = OWGKeychainGet(@"device_id");
        if (saved.length) {
            dev = saved;
            return;
        }
        NSString *idfv = UIDevice.currentDevice.identifierForVendor.UUIDString;
        if (!idfv.length) idfv = NSUUID.UUID.UUIDString;
        dev = [idfv copy];
        OWGKeychainSet(@"device_id", dev);
    });
    return dev;
}

static NSString *OWGNonce(void) {
    unsigned char buf[16];
    if (SecRandomCopyBytes(kSecRandomDefault, sizeof(buf), buf) != errSecSuccess) {
        uint64_t t = (uint64_t)([NSDate date].timeIntervalSince1970 * 1000.0);
        memcpy(buf, &t, sizeof(t));
        for (int i = 8; i < 16; i++) buf[i] = (unsigned char)(arc4random() & 0xff);
    }
    NSMutableString *s = [NSMutableString stringWithCapacity:32];
    for (int i = 0; i < 16; i++) [s appendFormat:@"%02x", buf[i]];
    return s;
}

static NSString *OWGAppVersion(void) {
    NSBundle *b = [NSBundle mainBundle];
    NSString *v = [b objectForInfoDictionaryKey:@"CFBundleShortVersionString"];
    NSString *build = [b objectForInfoDictionaryKey:@"CFBundleVersion"];
    if (v && build) return [NSString stringWithFormat:@"%@+%@", v, build];
    return v ?: build ?: @"0";
}

#pragma mark - crypto

static CFStringRef OWGDlsymCFString(const char *symbol) {
    void *p = dlsym(RTLD_DEFAULT, symbol);
    if (!p) return NULL;
    return *(CFStringRef *)p;
}

// Lấy SecKeyAlgorithm qua dlsym để không phụ thuộc header SDK
// (một số SDK/theos release thiếu khai báo cho hằng ECDSA/EdDSA).
static SecKeyAlgorithm OWGAlgSym(const char *symbol) {
    void *p = dlsym(RTLD_DEFAULT, symbol);
    if (!p) return NULL;
    CFStringRef v = *(CFStringRef *)p;
    return (SecKeyAlgorithm)v;   // SecKeyAlgorithm == CFStringRef typedef — không dùng __bridge
}

static SecKeyRef OWGCopyPublicKey(NSString *b64, NSString *alg, NSError **outErr) {
    NSData *der = [[NSData alloc] initWithBase64EncodedString:(b64 ?: @"")
                                                     options:NSDataBase64DecodingIgnoreUnknownCharacters];
    if (!der.length) {
        if (outErr) *outErr = [NSError errorWithDomain:@"OWNGate" code:-10
                                                 userInfo:@{NSLocalizedDescriptionKey:
                                                                @"public_key rỗng hoặc base64 sai"}];
        return NULL;
    }
    NSMutableArray *types = [NSMutableArray array];
    if ([alg isEqualToString:@"Ed25519"]) {
        CFStringRef t = OWGDlsymCFString("kSecAttrKeyTypeEd25519");
        // fallback: hằng số của Apple có giá trị trùng tên symbol
        if (!t) t = CFSTR("kSecAttrKeyTypeEd25519");
        if (t) [types addObject:(__bridge id)t];
    }
    [types addObject:(__bridge id)kSecAttrKeyTypeECSECPrimeRandom];

    CFErrorRef cfErr = NULL;
    for (id type in types) {
        NSDictionary *attrs = @{
            (__bridge id)kSecAttrKeyType: type,
            (__bridge id)kSecAttrKeyClass: (__bridge id)kSecAttrKeyClassPublic,
        };
        SecKeyRef key = SecKeyCreateWithData((__bridge CFDataRef)der,
                                             (__bridge CFDictionaryRef)attrs, &cfErr);
        if (key) return key;
    }
    if (outErr) {
        *outErr = (__bridge_transfer NSError *)cfErr;
        if (!*outErr) {
            *outErr = [NSError errorWithDomain:@"OWNGate" code:-11
                                        userInfo:@{NSLocalizedDescriptionKey:
                                                       @"không import được public key"}];
        }
    } else if (cfErr) {
        CFRelease(cfErr);
    }
    return NULL;
}

static BOOL OWGVerify(NSData *message, NSData *signature, NSError **outErr) {
    NSString *alg = OWGCfgString(@"alg", @"ES256");
    SecKeyRef key = OWGCopyPublicKey(OWGCfgString(@"public_key", @""), alg, outErr);
    if (!key) return NO;

    BOOL ok = NO;
    CFErrorRef cfErr = NULL;

    if ([alg isEqualToString:@"Ed25519"]) {
        // kSecKeyAlgorithmEdDSASignatureMessageCurve25519 có thể vắng trong header SDK → dlsym
        SecKeyAlgorithm a = OWGAlgSym("kSecKeyAlgorithmEdDSASignatureMessageCurve25519");
        if (!a) a = (SecKeyAlgorithm)CFSTR("kSecKeyAlgorithmEdDSASignatureMessageCurve25519");
        if (a) {
            ok = SecKeyVerifySignature(key, a,
                                       (__bridge CFDataRef)message,
                                       (__bridge CFDataRef)signature, &cfErr);
        }
    } else {
        // ưu tiên raw r||s (WebCrypto, RFC4754), rồi thử DER (X962)
        SecKeyAlgorithm a1 = OWGAlgSym("kSecKeyAlgorithmECDSASignatureMessageRFC4754SHA256");
        SecKeyAlgorithm a2 = OWGAlgSym("kSecKeyAlgorithmECDSASignatureMessageX962SHA256");
        if (a1) {
            ok = SecKeyVerifySignature(key, a1,
                                       (__bridge CFDataRef)message,
                                       (__bridge CFDataRef)signature, NULL);
        }
        if (!ok && a2) {
            ok = SecKeyVerifySignature(key, a2,
                                       (__bridge CFDataRef)message,
                                       (__bridge CFDataRef)signature, &cfErr);
        }
    }

    CFRelease(key);
    if (!ok && outErr) {
        *outErr = (__bridge_transfer NSError *)cfErr;
        if (!*outErr) {
            *outErr = [NSError errorWithDomain:@"OWNGate" code:-12
                                        userInfo:@{NSLocalizedDescriptionKey:
                                                       @"chữ ký server không hợp lệ"}];
        }
    } else if (cfErr) {
        CFRelease(cfErr);
    }
    return ok;
}

static NSString *OWGCanonical(NSString *appId, NSString *deviceId,
                              long long issuedAt, long long expiresAt, NSString *nonce) {
    return [NSString stringWithFormat:@"%@\n%@\n%@\n%lld\n%lld\n%@",
            kOWGCanonPrefix, appId, deviceId, issuedAt, expiresAt, nonce];
}

#pragma mark - network

static NSString *OWGJoinURL(NSString *base, NSString *path) {
    if (!base.length) return nil;
    if (!path.length) return base;
    if ([base hasSuffix:@"/"] && [path hasPrefix:@"/"])
        return [base stringByAppendingString:[path substringFromIndex:1]];
    if (![base hasSuffix:@"/"] && ![path hasPrefix:@"/"])
        return [NSString stringWithFormat:@"%@/%@", base, path];
    return [base stringByAppendingString:path];
}

static void OWGPost(NSDictionary *body,
                    void (^done)(NSDictionary *json, NSInteger status, NSError *err)) {
    NSString *urlStr = OWGJoinURL(OWGCfgString(@"endpoint", @""),
                                  OWGCfgString(@"validate_path", @"/api/v1/validate"));
    NSURL *url = [NSURL URLWithString:urlStr ?: @""];
    if (!url) {
        NSError *e = [NSError errorWithDomain:@"OWNGate" code:-20
                                        userInfo:@{NSLocalizedDescriptionKey: @"endpoint sai"}];
        done(nil, 0, e);
        return;
    }
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = @"POST";
    req.timeoutInterval = 20.0;
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    NSString *ua = OWGCfgString(@"user_agent", nil);
    if (ua.length) [req setValue:ua forHTTPHeaderField:@"User-Agent"];
    NSError *serr = nil;
    req.HTTPBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:&serr];
    if (!req.HTTPBody) {
        done(nil, 0, serr);
        return;
    }
    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    cfg.timeoutIntervalForRequest = 20.0;
    cfg.timeoutIntervalForResource = 30.0;
    NSURLSession *session = [NSURLSession sessionWithConfiguration:cfg];
    [[session dataTaskWithRequest:req
                completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        [session finishTasksAndInvalidate];
        NSInteger status = [resp isKindOfClass:NSHTTPURLResponse.class]
                               ? ((NSHTTPURLResponse *)resp).statusCode : 0;
        if (err) {
            done(nil, status, err);
            return;
        }
        if (!data.length) {
            done(nil, status, [NSError errorWithDomain:@"OWNGate" code:-21
                                                 userInfo:@{NSLocalizedDescriptionKey:
                                                                @"server trả rỗng"}]);
            return;
        }
        id json = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
        if (![json isKindOfClass:NSDictionary.class]) {
            done(nil, status, [NSError errorWithDomain:@"OWNGate" code:-22
                                                 userInfo:@{NSLocalizedDescriptionKey:
                                                                @"response không phải JSON"}]);
            return;
        }
        done(json, status, nil);
    }] resume];
}

#pragma mark - session cache

static NSDictionary *OWGSession(void) {
    NSString *raw = OWGKeychainGet(@"session");
    if (!raw.length) return nil;
    id obj = [NSJSONSerialization JSONObjectWithData:[raw dataUsingEncoding:NSUTF8StringEncoding]
                                            options:0 error:NULL];
    return [obj isKindOfClass:NSDictionary.class] ? obj : nil;
}

static void OWGSaveSession(NSString *appId, NSString *deviceId,
                           long long expiresAt, NSString *key) {
    NSDictionary *s = @{ @"app_id": appId ?: @"",
                         @"device_id": deviceId ?: @"",
                         @"expires_at": @(expiresAt),
                         @"key": key ?: @"" };
    NSData *d = [NSJSONSerialization dataWithJSONObject:s options:0 error:NULL];
    if (d) OWGKeychainSet(@"session", [[NSString alloc] initWithData:d
                                                           encoding:NSUTF8StringEncoding]);
}

static BOOL OWGSessionValid(NSString *appId, NSString *deviceId) {
    NSDictionary *s = OWGSession();
    if (!s) return NO;
    if (![s[@"app_id"] isEqual:appId]) return NO;
    if (![s[@"device_id"] isEqual:deviceId]) return NO;
    long long exp = [s[@"expires_at"] longLongValue];
    return exp > (long long)[NSDate date].timeIntervalSince1970;
}

#pragma mark - messages

static NSString *OWGMessageForCode(NSString *code) {
    if (!code.length) return @"Không kích hoạt được. Thử lại sau.";
    if ([code isEqualToString:@"KEY_NOT_FOUND"]) return @"Key không tồn tại. Kiểm tra lại.";
    if ([code isEqualToString:@"LICENSE_EXPIRED"]) return @"Key đã hết hạn.";
    if ([code isEqualToString:@"LICENSE_REVOKED"]) return @"Key đã bị thu hồi.";
    if ([code isEqualToString:@"DEVICE_LIMIT"]) return @"Key đã dùng đủ số thiết bị cho phép.";
    if ([code isEqualToString:@"DEVICE_BLOCKED"]) return @"Thiết bị này đã bị chặn.";
    if ([code isEqualToString:@"SIGN_FAILED"]) return @"Server lỗi khi ký, thử lại sau.";
    if ([code isEqualToString:@"BAD_REQUEST"]) return @"Key sai định dạng.";
    if ([code isEqualToString:@"BAD_SIGNATURE"]) return @"Server trả chữ ký không hợp lệ.";
    if ([code isEqualToString:@"NO_CONFIG"]) return @"Thiếu OWNGateConfig.json trong app.";
    if ([code isEqualToString:@"OFFLINE"]) return @"Không có mạng và chưa có bản quyền lưu sẵn.";
    return code;
}

#pragma mark - UI

@interface OWGGateView : UIView <UITextFieldDelegate>
@property (nonatomic, strong) UIView *card;
@property (nonatomic, strong) UILabel *titleLabel;
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) UILabel *deviceLabel;
@property (nonatomic, strong) UITextField *keyField;
@property (nonatomic, strong) UIButton *actionButton;
@property (nonatomic, strong) UIActivityIndicatorView *spinner;
@property (nonatomic, strong) NSString *pendingKey;
@end

@implementation OWGGateView

- (instancetype)initWithFrame:(CGRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.backgroundColor = [[UIColor blackColor] colorWithAlphaComponent:0.72];
        self.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;

        _card = [[UIView alloc] initWithFrame:CGRectZero];
        _card.backgroundColor = [UIColor colorWithRed:0.09 green:0.09 blue:0.12 alpha:1.0];
        _card.layer.cornerRadius = 16.0;
        _card.layer.masksToBounds = YES;
        [self addSubview:_card];

        _titleLabel = [[UILabel alloc] initWithFrame:CGRectZero];
        _titleLabel.text = @"Kích hoạt bản quyền";
        _titleLabel.textColor = [UIColor whiteColor];
        _titleLabel.font = [UIFont boldSystemFontOfSize:18.0];
        _titleLabel.textAlignment = NSTextAlignmentCenter;
        [_card addSubview:_titleLabel];

        _statusLabel = [[UILabel alloc] initWithFrame:CGRectZero];
        _statusLabel.textColor = [UIColor colorWithWhite:0.72 alpha:1.0];
        _statusLabel.font = [UIFont systemFontOfSize:13.0];
        _statusLabel.numberOfLines = 0;
        _statusLabel.textAlignment = NSTextAlignmentCenter;
        [_card addSubview:_statusLabel];

        _keyField = [[UITextField alloc] initWithFrame:CGRectZero];
        _keyField.borderStyle = UITextBorderStyleRoundedRect;
        _keyField.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.06];
        _keyField.textColor = [UIColor whiteColor];
        _keyField.tintColor = [UIColor whiteColor];
        _keyField.font = [UIFont monospacedSystemFontOfSize:14.0 weight:UIFontWeightMedium];
        _keyField.placeholder = @"ABC-XXXX-XXXX-XXXX";
        _keyField.autocapitalizationType = UITextAutocapitalizationTypeAllCharacters;
        _keyField.autocorrectionType = UITextAutocorrectionTypeNo;
        _keyField.spellCheckingType = UITextSpellCheckingTypeNo;
        _keyField.returnKeyType = UIReturnKeyGo;
        _keyField.delegate = self;
        [_card addSubview:_keyField];

        _actionButton = [UIButton buttonWithType:UIButtonTypeSystem];
        [_actionButton setTitle:@"Kích hoạt" forState:UIControlStateNormal];
        [_actionButton setTitleColor:[UIColor blackColor] forState:UIControlStateNormal];
        _actionButton.backgroundColor = [UIColor colorWithRed:0.36 green:0.85 blue:0.72 alpha:1.0];
        _actionButton.layer.cornerRadius = 10.0;
        _actionButton.titleLabel.font = [UIFont boldSystemFontOfSize:15.0];
        [_actionButton addTarget:self action:@selector(tapAction)
                forControlEvents:UIControlEventTouchUpInside];
        [_card addSubview:_actionButton];

        _deviceLabel = [[UILabel alloc] initWithFrame:CGRectZero];
        _deviceLabel.textColor = [UIColor colorWithWhite:0.45 alpha:1.0];
        _deviceLabel.font = [UIFont monospacedSystemFontOfSize:10.0 weight:UIFontWeightRegular];
        _deviceLabel.textAlignment = NSTextAlignmentCenter;
        _deviceLabel.text = [NSString stringWithFormat:@"ID thiết bị: %@", OWGDeviceID().uppercaseString];
        [_card addSubview:_deviceLabel];

        _spinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:
                        UIActivityIndicatorViewStyleMedium];
        _spinner.color = [UIColor whiteColor];
        _spinner.hidesWhenStopped = YES;
        [_card addSubview:_spinner];

        UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc]
            initWithTarget:self action:@selector(dismissKeyboard)];
        tap.cancelsTouchesInView = NO;
        [self addGestureRecognizer:tap];
    }
    return self;
}

- (void)layoutSubviews {
    [super layoutSubviews];
    CGFloat w = MIN(CGRectGetWidth(self.bounds) - 40.0, 330.0);
    CGFloat pad = 18.0;
    CGFloat y = 0.0;

    _titleLabel.frame = CGRectMake(pad, pad, w - pad * 2, 24.0);
    y = CGRectGetMaxY(_titleLabel.frame) + 10.0;
    _statusLabel.frame = CGRectMake(pad, y, w - pad * 2, 42.0);
    y = CGRectGetMaxY(_statusLabel.frame) + 10.0;
    _keyField.frame = CGRectMake(pad, y, w - pad * 2, 42.0);
    y = CGRectGetMaxY(_keyField.frame) + 12.0;
    _actionButton.frame = CGRectMake(pad, y, w - pad * 2, 44.0);
    y = CGRectGetMaxY(_actionButton.frame) + 12.0;
    _spinner.frame = CGRectMake((w - 20.0) / 2.0, y, 20.0, 20.0);
    _deviceLabel.frame = CGRectMake(pad, y + 22.0, w - pad * 2, 14.0);

    CGFloat cardH = CGRectGetMaxY(_deviceLabel.frame) + 14.0;
    _card.frame = CGRectMake(0, 0, w, cardH);
    _card.center = CGPointMake(CGRectGetMidX(self.bounds), CGRectGetMidY(self.bounds));
}

- (void)dismissKeyboard {
    [self endEditing:YES];
}

- (void)tapAction {
    NSString *key = [self.keyField.text stringByTrimmingCharactersInSet:
                        NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (!key.length) {
        self.statusLabel.text = @"Nhập key trước đã.";
        return;
    }
    self.pendingKey = key;
    self.statusLabel.text = @"Đang kiểm tra key …";
    dispatch_async(dispatch_get_main_queue(), ^{
        NSNotificationCenter *nc = NSNotificationCenter.defaultCenter;
        [nc postNotificationName:@"OWNGateRequestActivation" object:nil userInfo:@{@"key": key}];
    });
}

- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    [textField resignFirstResponder];
    [self tapAction];
    return YES;
}

@end

static void OWGActivateWithKey(NSString *key);

static OWGGateView *gOWGGate = nil;

static UIWindow *OWGKeyWindow(void) {
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (![scene isKindOfClass:UIWindowScene.class]) continue;
        for (UIWindow *w in ((UIWindowScene *)scene).windows) {
            if (w.isKeyWindow) return w;
        }
    }
    if ([UIApplication.sharedApplication.delegate respondsToSelector:@selector(window)])
        return [UIApplication.sharedApplication.delegate performSelector:@selector(window)];
    return UIApplication.sharedApplication.windows.firstObject;
}

static void OWGShowGate(NSString *message, BOOL busy) {
    if (!NSThread.isMainThread) {
        dispatch_async(dispatch_get_main_queue(), ^{ OWGShowGate(message, busy); });
        return;
    }
    UIWindow *win = OWGKeyWindow();
    if (!win) return;
    if (!gOWGGate) gOWGGate = [[OWGGateView alloc] initWithFrame:win.bounds];
    static BOOL observing = NO;
    if (!observing) {
        observing = YES;
        [[NSNotificationCenter defaultCenter] addObserverForName:@"OWNGateRequestActivation"
                                                         object:nil
                                                          queue:NSOperationQueue.mainQueue
                                                     usingBlock:^(NSNotification *note) {
            OWGActivateWithKey(note.userInfo[@"key"]);
        }];
    }
    gOWGGate.frame = win.bounds;
    [win addSubview:gOWGGate];
    [win bringSubviewToFront:gOWGGate];
    gOWGGate.statusLabel.text = message ?: @"";
    gOWGGate.actionButton.enabled = !busy;
    gOWGGate.keyField.enabled = !busy;
    if (busy) [gOWGGate.spinner startAnimating];
    else [gOWGGate.spinner stopAnimating];
}

static void OWGHideGate(void) {
    if (!NSThread.isMainThread) {
        dispatch_async(dispatch_get_main_queue(), ^{ OWGHideGate(); });
        return;
    }
    if (!gOWGGate) return;
    [UIView animateWithDuration:0.2 animations:^{
        gOWGGate.alpha = 0.0;
    } completion:^(BOOL finished) {
        [gOWGGate removeFromSuperview];
        gOWGGate.alpha = 1.0;
        gOWGGate = nil;
    }];
}

#pragma mark - validate

static void OWGValidate(NSString *key, BOOL showUI,
                        void (^done)(BOOL ok, NSString *code)) {
    NSDictionary *cfg = OWGConfig();
    NSString *appId = OWGCfgString(@"app_id", @"");
    NSString *deviceId = OWGDeviceID();
    if (!cfg.count || !appId.length || !OWGCfgString(@"endpoint", @"").length) {
        NSString *code = cfg.count ? @"NO_CONFIG" : @"NO_CONFIG";
        OWGLog(@"config thiếu: app_id/endpoint/public_key");
        if (showUI) OWGShowGate(OWGMessageForCode(code), NO);
        done(NO, code);
        return;
    }
    if (showUI) OWGShowGate(@"Đang kiểm tra bản quyền …", YES);

    NSString *nonce = OWGNonce();
    NSDictionary *body = @{
        @"app_id": appId,
        @"key": key ?: @"",
        @"device_id": deviceId,
        @"bundle_id": [NSBundle mainBundle].bundleIdentifier ?: @"",
        @"release_id": OWGCfgString(@"release_id", OWGAppVersion()),
        @"nonce": nonce,
        @"platform": @"ios",
        @"alg": OWGCfgString(@"alg", @"ES256"),
    };

    OWGPost(body, ^(NSDictionary *json, NSInteger status, NSError *err) {
        if (!json) {
            // mất mạng → xét cache
            if (OWGSessionValid(appId, deviceId)) {
                OWGLog(@"offline, dùng session cache");
                if (showUI) OWGHideGate();
                done(YES, @"OFFLINE_CACHE");
                return;
            }
            NSString *code = @"OFFLINE";
            OWGLog(@"validate lỗi mạng: %@", err.localizedDescription);
            if (showUI) OWGShowGate(@"Không kết nối được server.\nKiểm tra mạng rồi thử lại.", NO);
            done(NO, code);
            return;
        }

        BOOL approved = [json[@"approved"] boolValue];
        long long issuedAt = [json[@"issued_at"] longLongValue];
        long long expiresAt = [json[@"expires_at"] longLongValue];
        NSString *respNonce = [json[@"nonce"] isKindOfClass:NSString.class] ? json[@"nonce"] : @"";
        NSString *sigB64 = [json[@"signature"] isKindOfClass:NSString.class] ? json[@"signature"] : @"";
        NSString *code = [json[@"code"] isKindOfClass:NSString.class] ? json[@"code"] : @"";

        if (!approved) {
            OWGLog(@"server từ chối: %@", code ?: @"(no code)");
            if (showUI) OWGShowGate(OWGMessageForCode(code), NO);
            done(NO, code.length ? code : @"DENIED");
            return;
        }
        if (![respNonce isEqualToString:nonce]) {
            OWGLog(@"nonce lệch → có thể replay");
            if (showUI) OWGShowGate(OWGMessageForCode(@"BAD_SIGNATURE"), NO);
            done(NO, @"BAD_NONCE");
            return;
        }
        if (expiresAt > 0 && expiresAt <= (long long)[NSDate date].timeIntervalSince1970) {
            if (showUI) OWGShowGate(OWGMessageForCode(@"LICENSE_EXPIRED"), NO);
            done(NO, @"LICENSE_EXPIRED");
            return;
        }

        if (OWGCfgBool(@"skip_signature", NO)) {
            OWGLog(@"⚠️ skip_signature=true (chỉ dùng khi dev)");
        } else {
            NSString *canon = OWGCanonical(appId, deviceId, issuedAt, expiresAt, nonce);
            NSData *msg = [canon dataUsingEncoding:NSUTF8StringEncoding];
            NSData *sig = [[NSData alloc] initWithBase64EncodedString:sigB64
                                                              options:NSDataBase64DecodingIgnoreUnknownCharacters];
            NSError *verr = nil;
            if (!sig.length || !OWGVerify(msg, sig, &verr)) {
                OWGLog(@"verify chữ ký hỏng: %@", verr.localizedDescription);
                if (showUI) OWGShowGate(OWGMessageForCode(@"BAD_SIGNATURE"), NO);
                done(NO, @"BAD_SIGNATURE");
                return;
            }
        }

        OWGSaveSession(appId, deviceId, expiresAt, key);
        OWGKeychainSet(@"license_key", key);
        OWGLog(@"✅ bản quyền OK tới %lld", expiresAt);
        if (showUI) OWGHideGate();
        [[NSNotificationCenter defaultCenter] postNotificationName:kOWGNotifyStatus
                                                            object:nil
                                                          userInfo:@{@"status": @"activated"}];
        done(YES, @"OK");
    });
}

static void OWGActivateWithKey(NSString *key) {
    OWGValidate(key, YES, ^(BOOL ok, NSString *code) {
        if (!ok) OWGLog(@"kích hoạt thất bại: %@", code);
    });
}

static void OWGStart(void) {
    NSDictionary *cfg = OWGConfig();
    BOOL enforce = OWGEnforce();

    if (!cfg.count) {
        if (enforce && [OWGCfgString(@"on_missing_config", @"allow") isEqualToString:@"block"]) {
            OWGShowGate(@"App thiếu file cấu hình bản quyền.", NO);
        } else {
            OWGLog(@"không có config → bỏ qua gate");
        }
        return;
    }

    NSString *appId = OWGCfgString(@"app_id", @"");
    NSString *deviceId = OWGDeviceID();
    NSString *devKey = OWGCfgString(@"dev_key", nil);
    NSString *savedKey = OWGKeychainGet(@"license_key");

    if (devKey.length) {
        OWGLog(@"dùng dev_key trong config");
        OWGValidate(devKey, enforce, ^(BOOL ok, NSString *code) {});
        return;
    }

    if (OWGSessionValid(appId, deviceId)) {
        OWGLog(@"session còn hạn → cho vào app");
        [[NSNotificationCenter defaultCenter] postNotificationName:kOWGNotifyStatus
                                                            object:nil
                                                          userInfo:@{@"status": @"cached"}];
        if (OWGCfgBool(@"revalidate_on_launch", YES) && savedKey.length) {
            OWGValidate(savedKey, NO, ^(BOOL ok, NSString *code) {
                if (!ok && (enforce && ![code isEqualToString:@"OFFLINE"])) {
                    OWGShowGate(OWGMessageForCode(code), NO);
                }
            });
        }
        return;
    }

    if (!savedKey.length) {
        if (enforce) OWGShowGate(@"Nhập key để dùng app.", NO);
        else OWGLog(@"chưa có key (audit mode) → bỏ qua");
        return;
    }
    OWGValidate(savedKey, enforce, ^(BOOL ok, NSString *code) {
        if (!ok && enforce) OWGLog(@"gate đang chặn: %@", code);
    });
}

#pragma mark - public API + bootstrap

@interface OWNGate : NSObject
+ (BOOL)isActivated;
+ (void)showActivationUI;
+ (void)revalidate;
+ (NSString *)deviceIdentifier;
+ (NSString *)installedKey;
+ (void)clearLicense;
@end

@implementation OWNGate

+ (BOOL)isActivated {
    return OWGSessionValid(OWGCfgString(@"app_id", @""), OWGDeviceID());
}

+ (void)showActivationUI {
    OWGShowGate(@"Nhập key để kích hoạt.", NO);
}

+ (void)revalidate {
    NSString *key = OWGKeychainGet(@"license_key");
    if (key.length) OWGValidate(key, OWGEnforce(), ^(BOOL ok, NSString *code) {});
    else OWGStart();
}

+ (NSString *)deviceIdentifier {
    return OWGDeviceID();
}

+ (NSString *)installedKey {
    return OWGKeychainGet(@"license_key");
}

+ (void)clearLicense {
    OWGKeychainDelete(@"license_key");
    OWGKeychainDelete(@"session");
    OWGLog(@"đã xoá license trên máy");
}

@end

__attribute__((constructor))
static void OWNGateInit(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        OWGLog(@"loaded v1.0.0");
        NSNotificationCenter *nc = NSNotificationCenter.defaultCenter;
        [nc addObserverForName:UIApplicationDidFinishLaunchingNotification
                        object:nil
                         queue:NSOperationQueue.mainQueue
                    usingBlock:^(NSNotification *note) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.35 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ OWGStart(); });
        }];
        [nc addObserverForName:UIApplicationDidBecomeActiveNotification
                        object:nil
                         queue:NSOperationQueue.mainQueue
                    usingBlock:^(NSNotification *note) {
            if (!gOWGGate) return;   // đang mở form thì không tự chạy lại
            OWGStart();
        }];
    });
}