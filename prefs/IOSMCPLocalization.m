#import "IOSMCPLocalization.h"

@interface IOSMCPLocalizationAnchor : NSObject
@end
@implementation IOSMCPLocalizationAnchor
@end

NSString *IOSMCPLocalizedString(NSString *key) {
    if (!key.length) return @"";
    static NSBundle *english;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSBundle *bundle = [NSBundle bundleForClass:IOSMCPLocalizationAnchor.class];
        NSString *path = [bundle pathForResource:@"en" ofType:@"lproj"];
        english = (path ? [NSBundle bundleWithPath:path] : nil) ?: bundle;
    });
    return [english localizedStringForKey:key value:key table:nil] ?: key;
}
