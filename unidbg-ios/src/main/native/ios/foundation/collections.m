#import <Foundation/Foundation.h>

// The difference between two ordered collections, and property lists that are read and written with an error.

#pragma clang diagnostic ignored "-Wobjc-protocol-method-implementation"

/** The property list of a file, when it is a container of the class. */
static id containerOf(Class class, const char *kind, NSURL *url, NSError **error) {
  NSData *data = [NSData dataWithContentsOfURL:url options:0 error:error];
  if (!data) {
    return nil;
  }
  id list = [NSPropertyListSerialization propertyListWithData:data options:NSPropertyListImmutable format:NULL error:NULL];
  if ([list isKindOfClass:class]) {
    return list;
  }
  if (error) {
    NSString *text = [NSString stringWithFormat:@"%@ did not contain a top-level %s value", url.absoluteString, kind];
    *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileReadCorruptFileError userInfo:@{@"NSDebugDescription": text}];
  }
  return nil;
}

static BOOL writeContainer(id container, NSURL *url, NSError **error) {
  NSData *data = nil;
  if ([NSPropertyListSerialization propertyList:container isValidForFormat:NSPropertyListXMLFormat_v1_0]) {
    data = [NSPropertyListSerialization dataWithPropertyList:container format:NSPropertyListXMLFormat_v1_0 options:0 error:error];
  } else if (error) {
    NSDictionary *info = @{@"NSDebugDescription": @"Property list invalid for format"};
    *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSPropertyListWriteStreamError userInfo:info];
  }
  return data && [data writeToURL:url options:NSDataWritingAtomic error:error];
}

#define DIFFERENCE_IS(option) ((options & NSOrderedCollectionDifferenceCalculation##option) != 0)

@implementation NSOrderedCollectionChange {
  id _object;
  NSCollectionChangeType _changeType;
  NSUInteger _index;
  NSUInteger _associatedIndex;
}
@synthesize object = _object, changeType = _changeType, index = _index, associatedIndex = _associatedIndex;
+ (NSOrderedCollectionChange *)changeWithObject:(id)object type:(NSCollectionChangeType)type index:(NSUInteger)index {
  return [self changeWithObject:object type:type index:index associatedIndex:NSNotFound];
}
+ (NSOrderedCollectionChange *)changeWithObject:(id)object type:(NSCollectionChangeType)type index:(NSUInteger)index
                                associatedIndex:(NSUInteger)associatedIndex {
  return [[[self alloc] initWithObject:object type:type index:index associatedIndex:associatedIndex] autorelease];
}
- (instancetype)initWithObject:(id)object type:(NSCollectionChangeType)type index:(NSUInteger)index {
  return [self initWithObject:object type:type index:index associatedIndex:NSNotFound];
}
- (instancetype)initWithObject:(id)object type:(NSCollectionChangeType)type index:(NSUInteger)index
               associatedIndex:(NSUInteger)associatedIndex {
  if ((self = [super init])) {
    _object = [object retain];
    _changeType = type;
    _index = index;
    _associatedIndex = associatedIndex;
  }
  return self;
}
- (void)dealloc {
  [_object release];
  [super dealloc];
}
- (BOOL)isEqual:(id)other {
  if (![other isKindOfClass:[NSOrderedCollectionChange class]]) {
    return NO;
  }
  NSOrderedCollectionChange *change = other;
  return _changeType == change->_changeType && _index == change->_index && _associatedIndex == change->_associatedIndex
      && (_object == change->_object || [_object isEqual:change->_object]);
}
- (NSUInteger)hash {
  return [_object hash] ^ _index ^ (NSUInteger) _changeType << 32;
}
- (NSString *)description {
  return [NSString stringWithFormat:@"<%@: %p>(%@ of object %@ at index %lu)", [self class], self,
                                    _changeType == NSCollectionChangeInsert ? @"insertion" : @"removal", [_object debugDescription],
                                    (unsigned long) _index];
}
@end

@implementation NSOrderedCollectionDifference {
  NSArray *_insertions; // by index
  NSArray *_removals;
}
@synthesize insertions = _insertions, removals = _removals;
- (instancetype)initWithChanges:(NSArray<NSOrderedCollectionChange *> *)changes {
  if ((self = [super init])) {
    _insertions = [[self sorted:changes type:NSCollectionChangeInsert] retain];
    _removals = [[self sorted:changes type:NSCollectionChangeRemove] retain];
  }
  return self;
}
- (instancetype)initWithInsertIndexes:(NSIndexSet *)inserts insertedObjects:(NSArray *)insertedObjects
                        removeIndexes:(NSIndexSet *)removes removedObjects:(NSArray *)removedObjects {
  return [self initWithInsertIndexes:inserts insertedObjects:insertedObjects removeIndexes:removes removedObjects:removedObjects
                   additionalChanges:@[]];
}
- (instancetype)initWithInsertIndexes:(NSIndexSet *)inserts insertedObjects:(NSArray *)insertedObjects
                        removeIndexes:(NSIndexSet *)removes removedObjects:(NSArray *)removedObjects
                    additionalChanges:(NSArray<NSOrderedCollectionChange *> *)changes {
  NSMutableArray *all = [NSMutableArray arrayWithArray:changes];
  [self add:inserts objects:insertedObjects type:NSCollectionChangeInsert to:all];
  [self add:removes objects:removedObjects type:NSCollectionChangeRemove to:all];
  return [self initWithChanges:all];
}
- (void)dealloc {
  [_insertions release];
  [_removals release];
  [super dealloc];
}
/** The objects are nil when they were left out. */
- (void)add:(NSIndexSet *)indexes objects:(NSArray *)objects type:(NSCollectionChangeType)type to:(NSMutableArray *)changes {
  __block NSUInteger i = 0;
  [indexes enumerateIndexesUsingBlock:^(NSUInteger index, BOOL *stop) {
    [changes addObject:[NSOrderedCollectionChange changeWithObject:objects ? objects[i++] : nil type:type index:index]];
  }];
}
- (NSArray *)sorted:(NSArray *)changes type:(NSCollectionChangeType)type {
  NSMutableArray *sorted = [NSMutableArray array];
  for (NSOrderedCollectionChange *change in changes) {
    if (change.changeType == type) {
      [sorted addObject:change];
    }
  }
  [sorted sortUsingComparator:^NSComparisonResult(NSOrderedCollectionChange *a, NSOrderedCollectionChange *b) {
    if (a.index == b.index) {
      [NSException raise:NSInvalidArgumentException format:@"Two changes of the same type have the index %lu", (unsigned long) a.index];
    }
    return a.index < b.index ? NSOrderedAscending : NSOrderedDescending;
  }];
  return sorted;
}
- (BOOL)hasChanges {
  return _insertions.count || _removals.count;
}
/** The changes in the order in which they can be made one by one. */
- (NSArray *)changes {
  return [_removals.reverseObjectEnumerator.allObjects arrayByAddingObjectsFromArray:_insertions];
}
- (NSOrderedCollectionDifference *)differenceByTransformingChangesWithBlock:
    (NSOrderedCollectionChange<id> * (^)(NSOrderedCollectionChange<id> *))block {
  NSMutableArray *changes = [NSMutableArray array];
  for (NSOrderedCollectionChange *change in [self changes]) {
    [changes addObject:block(change)];
  }
  return [[[NSOrderedCollectionDifference alloc] initWithChanges:changes] autorelease];
}
- (instancetype)inverseDifference {
  return (id) [self differenceByTransformingChangesWithBlock:^(NSOrderedCollectionChange *change) {
    NSCollectionChangeType type = change.changeType == NSCollectionChangeInsert ? NSCollectionChangeRemove : NSCollectionChangeInsert;
    return [NSOrderedCollectionChange changeWithObject:change.object type:type index:change.index associatedIndex:change.associatedIndex];
  }];
}
- (NSUInteger)countByEnumeratingWithState:(NSFastEnumerationState *)state objects:(id *)buffer count:(NSUInteger)length {
  return [[self changes] countByEnumeratingWithState:state objects:buffer count:length];
}
- (BOOL)isEqual:(id)other {
  return [other isKindOfClass:[NSOrderedCollectionDifference class]] && [[self changes] isEqual:[other changes]];
}
- (NSUInteger)hash {
  return _insertions.count ^ _removals.count << 16;
}
- (NSString *)description {
  return [NSString stringWithFormat:@"<%@: %p>%@", [self class], self, [self changes]];
}
@end

/** Myers: the shortest way from old to new. furthest[d][k] is how far into old d changes lead with k more removals than insertions. */
static NSOrderedCollectionDifference *differenceOf(NSArray *old, NSArray *new, NSOrderedCollectionDifferenceCalculationOptions options,
                                                   BOOL (^equal)(id, id)) {
  NSInteger m = (NSInteger) old.count, n = (NSInteger) new.count, found = -1;
  NSMutableArray *steps = [NSMutableArray array];
  for (NSInteger d = 0; found < 0; d++) {
    NSMutableData *data = [NSMutableData dataWithLength:(NSUInteger) (2 * d + 1) * sizeof(NSInteger)];
    NSInteger *now = (NSInteger *) data.mutableBytes + d, *before = d ? (NSInteger *) [steps.lastObject bytes] + d - 1 : NULL;
    for (NSInteger k = -d; k <= d && found < 0; k += 2) {
      NSInteger x = d == 0 ? 0 : k == -d || (k != d && before[k - 1] < before[k + 1]) ? before[k + 1] : before[k - 1] + 1;
      while (x < m && x - k < n && x - k >= 0 && equal(new[(NSUInteger) (x - k)], old[(NSUInteger) x])) {
        x++;
      }
      now[k] = x;
      if (x >= m && x - k >= n) {
        found = d;
      }
    }
    [steps addObject:data];
  }
  NSMutableArray *removals = [NSMutableArray array], *insertions = [NSMutableArray array];
  NSInteger k = m - n;
  for (NSInteger d = found; d > 0; d--) {
    const NSInteger *before = (const NSInteger *) [steps[(NSUInteger) d - 1] bytes] + d - 1;
    if (k == -d || (k != d && before[k - 1] < before[k + 1])) {
      k++;
      [insertions addObject:@(before[k] - k)];
    } else {
      k--;
      [removals addObject:@(before[k])];
    }
  }
  NSMutableDictionary *moves = [NSMutableDictionary dictionary]; // index in old -> index in new
  if (DIFFERENCE_IS(InferMoves)) {
    for (NSNumber *removal in removals) {
      id object = old[removal.unsignedIntegerValue];
      BOOL (^same)(id, NSUInteger, BOOL *) = ^BOOL(NSNumber *index, NSUInteger i, BOOL *stop) { return equal(new[index.unsignedIntegerValue], object); };
      BOOL (^twin)(id, NSUInteger, BOOL *) = ^BOOL(NSNumber *index, NSUInteger i, BOOL *stop) { return equal(old[index.unsignedIntegerValue], object); };
      NSIndexSet *targets = [insertions indexesOfObjectsPassingTest:same];
      if (targets.count == 1 && [removals indexesOfObjectsPassingTest:twin].count == 1) {
        moves[removal] = insertions[targets.firstIndex];
      }
    }
  }
  NSMutableArray *changes = [NSMutableArray array];
  for (NSNumber *removal in removals) {
    NSNumber *target = moves[removal];
    [changes addObject:[NSOrderedCollectionChange changeWithObject:DIFFERENCE_IS(OmitRemovedObjects) ? nil : old[removal.unsignedIntegerValue]
                                                              type:NSCollectionChangeRemove
                                                             index:removal.unsignedIntegerValue
                                                   associatedIndex:target ? target.unsignedIntegerValue : NSNotFound]];
  }
  for (NSNumber *insertion in insertions) {
    NSNumber *source = [moves allKeysForObject:insertion].firstObject;
    [changes addObject:[NSOrderedCollectionChange changeWithObject:DIFFERENCE_IS(OmitInsertedObjects) ? nil : new[insertion.unsignedIntegerValue]
                                                              type:NSCollectionChangeInsert
                                                             index:insertion.unsignedIntegerValue
                                                   associatedIndex:source ? source.unsignedIntegerValue : NSNotFound]];
  }
  return [[[NSOrderedCollectionDifference alloc] initWithChanges:changes] autorelease];
}

static BOOL (^const kIsEqual)(id, id) = ^BOOL(id a, id b) { return [a isEqual:b]; };

/** An array or an ordered set, which have the same methods for it. */
static void apply(id collection, NSOrderedCollectionDifference *difference) {
  for (NSOrderedCollectionChange *removal in difference.removals.reverseObjectEnumerator) {
    [collection removeObjectAtIndex:removal.index];
  }
  for (NSOrderedCollectionChange *insertion in difference.insertions) {
    [collection insertObject:insertion.object atIndex:insertion.index];
  }
}

static id applied(id collection, NSOrderedCollectionDifference *difference) {
  id changed = [[collection mutableCopy] autorelease];
  @try {
    apply(changed, difference);
  } @catch (NSException *_) {
    return nil; // it is the difference to another collection
  }
  return changed;
}

@implementation NSArray (NewerArray)
+ (NSArray *)arrayWithContentsOfURL:(NSURL *)url error:(NSError **)error {
  return containerOf([NSArray class], "array", url, error);
}
- (NSArray *)initWithContentsOfURL:(NSURL *)url error:(NSError **)error {
  NSArray *array = containerOf([NSArray class], "array", url, error);
  if (array) {
    return [self initWithArray:array];
  }
  [self release];
  return nil;
}
- (BOOL)writeToURL:(NSURL *)url error:(NSError **)error {
  return writeContainer(self, url, error);
}
- (NSOrderedCollectionDifference *)differenceFromArray:(NSArray *)other {
  return [self differenceFromArray:other withOptions:0];
}
- (NSOrderedCollectionDifference *)differenceFromArray:(NSArray *)other withOptions:(NSOrderedCollectionDifferenceCalculationOptions)options {
  return [self differenceFromArray:other withOptions:options usingEquivalenceTest:kIsEqual];
}
- (NSOrderedCollectionDifference *)differenceFromArray:(NSArray *)other withOptions:(NSOrderedCollectionDifferenceCalculationOptions)options
                                  usingEquivalenceTest:(BOOL (^)(id, id))block {
  return differenceOf(other, self, options, block);
}
- (NSArray *)arrayByApplyingDifference:(NSOrderedCollectionDifference *)difference {
  return applied(self, difference);
}
@end

@implementation NSMutableArray (NewerArray)
- (void)applyDifference:(NSOrderedCollectionDifference *)difference {
  apply(self, difference);
}
@end

@implementation NSOrderedSet (NewerOrderedSet)
- (NSOrderedCollectionDifference *)differenceFromOrderedSet:(NSOrderedSet *)other {
  return [self differenceFromOrderedSet:other withOptions:0];
}
- (NSOrderedCollectionDifference *)differenceFromOrderedSet:(NSOrderedSet *)other
                                                withOptions:(NSOrderedCollectionDifferenceCalculationOptions)options {
  return [self differenceFromOrderedSet:other withOptions:options usingEquivalenceTest:kIsEqual];
}
- (NSOrderedCollectionDifference *)differenceFromOrderedSet:(NSOrderedSet *)other
                                                withOptions:(NSOrderedCollectionDifferenceCalculationOptions)options
                                       usingEquivalenceTest:(BOOL (^)(id, id))block {
  return differenceOf(other.array, self.array, options, block);
}
- (NSOrderedSet *)orderedSetByApplyingDifference:(NSOrderedCollectionDifference *)difference {
  return applied(self, difference);
}
@end

@implementation NSMutableOrderedSet (NewerOrderedSet)
- (void)applyDifference:(NSOrderedCollectionDifference *)difference {
  apply(self, difference);
}
@end

@implementation NSDictionary (NewerDictionary)
+ (NSDictionary *)dictionaryWithContentsOfURL:(NSURL *)url error:(NSError **)error {
  return containerOf([NSDictionary class], "dictionary", url, error);
}
- (NSDictionary *)initWithContentsOfURL:(NSURL *)url error:(NSError **)error {
  NSDictionary *dictionary = containerOf([NSDictionary class], "dictionary", url, error);
  if (dictionary) {
    return [self initWithDictionary:dictionary];
  }
  [self release];
  return nil;
}
- (BOOL)writeToURL:(NSURL *)url error:(NSError **)error {
  return writeContainer(self, url, error);
}
@end
