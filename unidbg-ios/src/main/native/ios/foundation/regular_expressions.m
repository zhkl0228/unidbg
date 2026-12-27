#import <Foundation/Foundation.h>
#import <objc/runtime.h>

// Groups with a name in regular expressions, which the ICU of iOS 7.1 does not know: it gets them by their number.

#pragma clang diagnostic ignored "-Wobjc-protocol-method-implementation"

/** The pattern without names, and the number of each name. */
static NSString *withoutNames(NSString *pattern, NSMutableDictionary *names) {
  NSMutableString *result = [NSMutableString string];
  NSInteger groups = 0, inSet = 0;
  NSMutableArray *references = [NSMutableArray array]; // where \k<name> is in the result, and the name
  for (NSUInteger i = 0, length = pattern.length; i < length; i++) {
    unichar c = [pattern characterAtIndex:i], next = i + 1 < length ? [pattern characterAtIndex:i + 1] : 0;
    if (c == '\\' && next == 'Q') {
      NSRange end = [pattern rangeOfString:@"\\E" options:0 range:NSMakeRange(i, length - i)];
      NSUInteger to = end.location == NSNotFound ? length : NSMaxRange(end);
      [result appendString:[pattern substringWithRange:NSMakeRange(i, to - i)]];
      i = to - 1;
    } else if (c == '\\' && next == 'k' && i + 2 < length && [pattern characterAtIndex:i + 2] == '<') {
      NSUInteger end = [pattern rangeOfString:@">" options:0 range:NSMakeRange(i, length - i)].location;
      if (end == NSNotFound) {
        return pattern;
      }
      [references addObject:@[@(result.length), [pattern substringWithRange:NSMakeRange(i + 3, end - i - 3)]]];
      i = end;
    } else if (c == '\\') {
      [result appendFormat:@"%C%C", c, next];
      i++;
    } else if (c == '(' && !inSet) {
      [result appendString:@"("];
      BOOL named = next == '?' && i + 3 < length && [pattern characterAtIndex:i + 2] == '<'
          && [[NSCharacterSet letterCharacterSet] characterIsMember:[pattern characterAtIndex:i + 3]];
      if (named) {
        NSUInteger end = [pattern rangeOfString:@">" options:0 range:NSMakeRange(i, length - i)].location;
        if (end == NSNotFound) {
          return pattern;
        }
        names[[pattern substringWithRange:NSMakeRange(i + 3, end - i - 3)]] = @(++groups);
        i = end;
      } else if (next != '?') {
        groups++;
      }
    } else {
      inSet += c == '[' ? 1 : c == ']' && inSet ? -1 : 0;
      [result appendFormat:@"%C", c];
    }
  }
  for (NSArray *reference in references.reverseObjectEnumerator) {
    NSNumber *number = names[reference[1]];
    if (!number) {
      return pattern; // it is the ICU that has the error
    }
    [result insertString:[NSString stringWithFormat:@"(?:\\%@)", number] atIndex:[reference[0] unsignedIntegerValue]];
  }
  return names.count ? result : pattern;
}

static const char namesKey, patternKey;

@implementation NSRegularExpression (NewerGroups)
+ (void)load {
  SEL selectors[] = { @selector(initWithPattern:options:error:), @selector(pattern) };
  for (int i = 0; i < 2; i++) {
    SEL new = NSSelectorFromString([@"unidbg_" stringByAppendingString:NSStringFromSelector(selectors[i])]);
    method_exchangeImplementations(class_getInstanceMethod(self, selectors[i]), class_getInstanceMethod(self, new));
  }
}
- (instancetype)unidbg_initWithPattern:(NSString *)pattern options:(NSRegularExpressionOptions)options error:(NSError **)error {
  if (options & NSRegularExpressionIgnoreMetacharacters || [pattern rangeOfString:@"(?<"].location == NSNotFound) {
    return [self unidbg_initWithPattern:pattern options:options error:error];
  }
  NSMutableDictionary *names = [NSMutableDictionary dictionary];
  NSRegularExpression *expression = [self unidbg_initWithPattern:withoutNames(pattern, names) options:options error:error];
  if (names.count) {
    objc_setAssociatedObject(expression, &namesKey, names, OBJC_ASSOCIATION_RETAIN);
    objc_setAssociatedObject(expression, &patternKey, pattern, OBJC_ASSOCIATION_COPY);
  }
  return expression;
}
- (NSString *)unidbg_pattern {
  return objc_getAssociatedObject(self, &patternKey) ?: [self unidbg_pattern];
}
@end

@implementation NSTextCheckingResult (NewerGroups)
- (NSRange)rangeWithName:(NSString *)name {
  NSNumber *number = objc_getAssociatedObject(self.regularExpression, &namesKey)[name];
  return number ? [self rangeAtIndex:number.unsignedIntegerValue] : NSMakeRange(NSNotFound, 0);
}
@end
