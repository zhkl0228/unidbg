#import "formatters.h"
#import <objc/runtime.h>

// NSUnit and its classes, NSMeasurement, and the formatters of measurements, masses, lengths and energies.

struct unit {
  const char *class, *name, *symbol;
  double factor, constant;
  int number;
  /** Short, medium and long, first in English and then in Chinese */
  const char *names[6];
};

#define UNIT(class, name, symbol, factor, constant, number, ...) { "NSUnit" #class, #name, symbol, factor, constant, number, { __VA_ARGS__ } },
#define PLAIN(class, name, symbol, factor, constant) { "NSUnit" #class, #name, symbol, factor, constant, -1 },
static const struct unit units[] = {
#include "units.inc"
};
#define EACH_UNIT(each) const struct unit *each = units; each < units + sizeof(units) / sizeof(*units); each++

@implementation NSUnitConverter
- (double)baseUnitValueFromValue:(double)value {
  return value;
}
- (double)valueFromBaseUnitValue:(double)baseUnitValue {
  return baseUnitValue;
}
@end

@implementation NSUnitConverterLinear
- (instancetype)initWithCoefficient:(double)coefficient {
  return [self initWithCoefficient:coefficient constant:0];
}
- (instancetype)initWithCoefficient:(double)coefficient constant:(double)constant {
  self = [super init];
  _coefficient = coefficient;
  _constant = constant;
  return self;
}
- (double)baseUnitValueFromValue:(double)value {
  return value * _coefficient + _constant;
}
- (double)valueFromBaseUnitValue:(double)baseUnitValue {
  return (baseUnitValue - _constant) / _coefficient;
}
- (BOOL)isEqual:(id)object {
  return [object isMemberOfClass:self.class] && ((NSUnitConverterLinear *) object)->_coefficient == _coefficient
      && ((NSUnitConverterLinear *) object)->_constant == _constant;
}
- (NSUInteger)hash {
  return @(_coefficient).hash ^ @(_constant).hash;
}
+ (BOOL)supportsSecureCoding {
  return YES;
}
- (void)encodeWithCoder:(NSCoder *)coder {
  [coder encodeDouble:_coefficient forKey:@"NS.coefficient"];
  [coder encodeDouble:_constant forKey:@"NS.constant"];
}
- (instancetype)initWithCoder:(NSCoder *)coder {
  return [self initWithCoefficient:[coder decodeDoubleForKey:@"NS.coefficient"] constant:[coder decodeDoubleForKey:@"NS.constant"]];
}
@end

/** The more, the less: liters for a distance against the distance for a gallon. */
@interface NSUnitConverterReciprocal : NSUnitConverter <NSSecureCoding>
@end
@implementation NSUnitConverterReciprocal {
  double reciprocal;
}
- (instancetype)initWithReciprocal:(double)value {
  self = [super init];
  reciprocal = value;
  return self;
}
- (double)baseUnitValueFromValue:(double)value {
  return reciprocal / value;
}
- (double)valueFromBaseUnitValue:(double)baseUnitValue {
  return reciprocal / baseUnitValue;
}
- (BOOL)isEqual:(id)object {
  return [object isMemberOfClass:self.class] && ((NSUnitConverterReciprocal *) object)->reciprocal == reciprocal;
}
- (NSUInteger)hash {
  return @(reciprocal).hash;
}
+ (BOOL)supportsSecureCoding {
  return YES;
}
- (void)encodeWithCoder:(NSCoder *)coder {
  [coder encodeDouble:reciprocal forKey:@"NS.reciprocal"];
}
- (instancetype)initWithCoder:(NSCoder *)coder {
  return [self initWithReciprocal:[coder decodeDoubleForKey:@"NS.reciprocal"]];
}
@end

@implementation NSUnit
- (instancetype)initWithSymbol:(NSString *)symbol {
  self = [super init];
  _symbol = [symbol copy];
  return self;
}
- (NSString *)description {
  return [NSString stringWithFormat:@"<%@: %p> %@", self.class, self, _symbol];
}
- (BOOL)isEqual:(id)object {
  return [object isMemberOfClass:self.class] && [((NSUnit *) object)->_symbol isEqualToString:_symbol];
}
- (NSUInteger)hash {
  return _symbol.hash;
}
- (id)copyWithZone:(NSZone *)zone {
  return self;
}
+ (BOOL)supportsSecureCoding {
  return YES;
}
- (void)encodeWithCoder:(NSCoder *)coder {
  [coder encodeObject:_symbol forKey:@"NS.symbol"];
}
- (instancetype)initWithCoder:(NSCoder *)coder {
  return [self initWithSymbol:[coder decodeObjectOfClass:NSString.class forKey:@"NS.symbol"]];
}
@end

@implementation NSDimension
- (instancetype)initWithSymbol:(NSString *)symbol {
  return [self initWithSymbol:symbol converter:[NSUnitConverter new]];
}
- (instancetype)initWithSymbol:(NSString *)symbol converter:(NSUnitConverter *)converter {
  self = [super initWithSymbol:symbol];
  _converter = converter;
  return self;
}
+ (instancetype)baseUnit {
  [NSException raise:NSInvalidArgumentException format:@"*** You must override baseUnit in your class %@ to define its base unit.", self];
  return nil;
}
- (BOOL)isEqual:(id)object {
  return [super isEqual:object] && [((NSDimension *) object)->_converter isEqual:_converter];
}
/** A class that has its own initWithCoder: has to say this again. */
+ (BOOL)supportsSecureCoding {
  return YES;
}
- (void)encodeWithCoder:(NSCoder *)coder {
  [super encodeWithCoder:coder];
  [coder encodeObject:_converter forKey:@"NS.converter"];
  const struct unit *known = known_unit(self);
  [coder encodeInteger:known ? known->number : -1 forKey:@"NS.specifier"];
}
- (instancetype)initWithCoder:(NSCoder *)coder {
  NSSet *converters = [NSSet setWithObjects:NSUnitConverterLinear.class, NSUnitConverterReciprocal.class, nil];
  return [self initWithSymbol:[coder decodeObjectOfClass:NSString.class forKey:@"NS.symbol"]
                    converter:[coder decodeObjectOfClasses:converters forKey:@"NS.converter"]];
}

/** A unit of the table is made when it is asked for the first time, and is the same object from then on. */
static id unit(id self, SEL name) {
  static NSMutableDictionary *made;
  static dispatch_once_t once;
  dispatch_once(&once, ^{ made = [NSMutableDictionary new]; });
  for (Class class = self; class; class = class_getSuperclass(class)) {
    for (EACH_UNIT(one)) {
      if (strcmp(one->name, sel_getName(name)) == 0 && strcmp(one->class, class_getName(class)) == 0) {
        NSString *key = [NSString stringWithFormat:@"%s.%s", one->class, one->name];
        @synchronized (made) {
          if (!made[key]) {
            NSUnitConverter *converter = one->factor < 0 ? [[NSUnitConverterReciprocal alloc] initWithReciprocal:-one->factor]
                : [[NSUnitConverterLinear alloc] initWithCoefficient:one->factor constant:one->constant];
            made[key] = [[class alloc] initWithSymbol:@(one->symbol) converter:converter];
          }
          return made[key];
        }
      }
    }
  }
  return nil;
}
+ (BOOL)resolveClassMethod:(SEL)name {
  for (EACH_UNIT(one)) {
    if (strcmp(one->name, sel_getName(name)) == 0 && [self isSubclassOfClass:objc_getClass(one->class)]) {
      class_addMethod(object_getClass(objc_getClass(one->class)), name, (IMP) unit, "@16@0:8");
      return YES;
    }
  }
  return [super resolveClassMethod:name];
}
/** What the table has on a unit, NULL for one that a program made. */
static const struct unit *known_unit(NSUnit *own) {
  if (![own isKindOfClass:NSDimension.class]) {
    return NULL;
  }
  for (EACH_UNIT(one)) {
    if (strcmp(one->class, object_getClassName(own)) == 0 && strcmp(one->symbol, own.symbol.UTF8String) == 0
        && [unit(own.class, sel_registerName(one->name)) isEqual:own]) {
      return one;
    }
  }
  return NULL;
}
@end

/** The one that only the formatters of the system use */
@interface NSUnitEnergy (Food)
@property (class, readonly, copy) NSUnitEnergy *foodcalories;
@end

#pragma clang diagnostic ignored "-Wincomplete-implementation"
#define DIMENSION(class, base) \
@implementation NSUnit##class \
+ (instancetype)baseUnit { \
  return (id) NSUnit##class.base; \
} \
@end
DIMENSION(Acceleration, metersPerSecondSquared)
DIMENSION(Angle, degrees)
DIMENSION(Area, squareMeters)
DIMENSION(Dispersion, partsPerMillion)
DIMENSION(Duration, seconds)
DIMENSION(ElectricCharge, coulombs)
DIMENSION(ElectricCurrent, amperes)
DIMENSION(ElectricPotentialDifference, volts)
DIMENSION(ElectricResistance, ohms)
DIMENSION(Energy, joules)
DIMENSION(Frequency, hertz)
DIMENSION(FuelEfficiency, litersPer100Kilometers)
DIMENSION(Illuminance, lux)
DIMENSION(InformationStorage, bytes)
DIMENSION(Length, meters)
DIMENSION(Mass, kilograms)
DIMENSION(Power, watts)
DIMENSION(Pressure, newtonsPerMetersSquared)
DIMENSION(Speed, metersPerSecond)
DIMENSION(Temperature, kelvin)
DIMENSION(Volume, liters)

@implementation NSUnitConcentrationMass
+ (instancetype)baseUnit {
  return (id) NSUnitConcentrationMass.gramsPerLiter;
}
+ (NSUnitConcentrationMass *)millimolesPerLiterWithGramsPerMole:(double)gramsPerMole {
  return [[self alloc] initWithSymbol:@"mmol/L" converter:[[NSUnitConverterLinear alloc] initWithCoefficient:gramsPerMole / 1000]];
}
@end

@implementation NSMeasurement
- (instancetype)initWithDoubleValue:(double)doubleValue unit:(NSUnit *)unit {
  self = [super init];
  _doubleValue = doubleValue;
  _unit = [unit copy];
  return self;
}
/** The class right below NSDimension, which is what two units have to share. */
static Class dimension(NSUnit *unit) {
  Class class = unit.class;
  while (class && class_getSuperclass(class) != NSDimension.class) {
    class = class_getSuperclass(class);
  }
  return class;
}
- (BOOL)canBeConvertedToUnit:(NSUnit *)unit {
  return [unit isEqual:_unit] || (dimension(unit) && dimension(unit) == dimension(_unit));
}
- (NSMeasurement *)measurementByConvertingToUnit:(NSUnit *)unit {
  if (![self canBeConvertedToUnit:unit]) {
    [NSException raise:NSInvalidArgumentException format:@"Cannot convert measurements of differing unit types! self: %@ unit: %@", _unit.class, unit.class];
  }
  if ([unit isEqual:_unit]) {
    return self;
  }
  double base = [((NSDimension *) _unit).converter baseUnitValueFromValue:_doubleValue];
  return [[NSMeasurement alloc] initWithDoubleValue:[((NSDimension *) unit).converter valueFromBaseUnitValue:base] unit:unit];
}
/** Two of the same unit keep it, others go to the base unit. */
- (NSMeasurement *)combine:(NSMeasurement *)other sign:(int)sign name:(NSString *)name {
  if ([_unit isEqual:other.unit]) {
    return [[NSMeasurement alloc] initWithDoubleValue:_doubleValue + sign * other.doubleValue unit:_unit];
  }
  if (![self canBeConvertedToUnit:other.unit]) {
    [NSException raise:NSInvalidArgumentException format:@"Cannot %@ measurements of differing unit types! lhs: %@ rhs: %@", name, _unit.class, other.unit.class];
  }
  NSUnit *base = [dimension(_unit) baseUnit];
  double value = [self measurementByConvertingToUnit:base].doubleValue + sign * [other measurementByConvertingToUnit:base].doubleValue;
  return [[NSMeasurement alloc] initWithDoubleValue:value unit:base];
}
- (NSMeasurement *)measurementByAddingMeasurement:(NSMeasurement *)measurement {
  return [self combine:measurement sign:1 name:@"add"];
}
- (NSMeasurement *)measurementBySubtractingMeasurement:(NSMeasurement *)measurement {
  return [self combine:measurement sign:-1 name:@"subtract"];
}
- (NSString *)description {
  return [NSString stringWithFormat:@"<%@: %p> value: %f unit: %@", self.class, self, _doubleValue, _unit.symbol];
}
- (BOOL)isEqual:(id)object {
  return [object isKindOfClass:NSMeasurement.class] && ((NSMeasurement *) object).doubleValue == _doubleValue
      && [((NSMeasurement *) object).unit isEqual:_unit];
}
- (NSUInteger)hash {
  return @(_doubleValue).hash ^ _unit.hash;
}
- (id)copyWithZone:(NSZone *)zone {
  return self;
}
+ (BOOL)supportsSecureCoding {
  return YES;
}
- (void)encodeWithCoder:(NSCoder *)coder {
  [coder encodeDouble:_doubleValue forKey:@"NS.value"];
  [coder encodeObject:_unit forKey:@"NS.unit"];
}
- (instancetype)initWithCoder:(NSCoder *)coder {
  return [self initWithDoubleValue:[coder decodeDoubleForKey:@"NS.value"] unit:[coder decodeObjectOfClass:NSUnit.class forKey:@"NS.unit"]];
}
@end

/** The part of the names for one, for other numbers or without a number. ICU 51 has no names of units, so that only these two languages have any. */
static NSString *unit_name(NSUnit *unit, NSFormattingUnitStyle style, NSLocale *locale, int part) {
  const struct unit *known = known_unit(unit);
  NSString *language = [locale objectForKey:NSLocaleLanguageCode];
  BOOL chinese = [language isEqualToString:@"zh"];
  if (!known || known->number == -1 || !(chinese || [language isEqualToString:@"en"])) {
    return part == 2 ? unit.symbol : [@"% " stringByAppendingString:unit.symbol];
  }
  int index = style == NSFormattingUnitStyleLong ? 2 : style == NSFormattingUnitStyleShort ? 0 : 1;
  NSArray *parts = [@(known->names[chinese ? 3 + index : index]) componentsSeparatedByString:@"|"];
  return parts[chinese ? part / 2 : part];
}
static NSString *unit_string(double value, NSUnit *unit, NSFormattingUnitStyle style, NSNumberFormatter *formatter) {
  NSString *number = [formatter stringFromNumber:@(value)];
  int part = [number isEqualToString:[formatter stringFromNumber:@1]] ? 0 : 1;
  return [unit_name(unit, style, formatter.locale, part) stringByReplacingOccurrencesOfString:@"%" withString:number];
}

static NSNumberFormatter *decimal() {
  NSNumberFormatter *formatter = [NSNumberFormatter new];
  formatter.numberStyle = NSNumberFormatterDecimalStyle;
  return formatter;
}
static NSString *region(NSLocale *locale) {
  return [locale objectForKey:NSLocaleCountryCode] ?: @"001";
}
static BOOL one_of(NSString *region, NSString *regions) {
  return [[regions componentsSeparatedByString:@" "] containsObject:region];
}

@implementation NSMeasurementFormatter {
  NSNumberFormatter *numbers;
  NSLocale *own;
}
@synthesize unitOptions = _unitOptions, unitStyle = _unitStyle;
- (instancetype)init {
  self = [super init];
  _unitStyle = NSFormattingUnitStyleMedium;
  return self;
}
- (NSLocale *)locale {
  return own ?: NSLocale.currentLocale;
}
- (void)setLocale:(NSLocale *)locale {
  own = [locale copy];
  numbers.locale = self.locale;
}
- (NSNumberFormatter *)numberFormatter {
  @synchronized (self) {
    if (!numbers) {
      numbers = decimal();
      numbers.locale = self.locale;
    }
    return numbers;
  }
}
- (void)setNumberFormatter:(NSNumberFormatter *)numberFormatter {
  @synchronized (self) {
    numbers = [numberFormatter copy];
  }
}

/** The first of the units that the value is below the limit of. The limits are in the base unit, and are those of iOS 27.2. */
static NSUnit *scale(double value, NSArray *units, const double *limits) {
  NSUInteger i = 0;
  while (i < units.count - 1 && value >= limits[i]) {
    i++;
  }
  return units[i];
}
#define SCALE(units, ...) scale(fabs(base), units, (const double[]) { __VA_ARGS__ })

/** What is usual in the region of the locale. A unit that has no name goes to the base unit. */
- (NSUnit *)usual:(NSMeasurement *)measurement {
  NSUnit *unit = measurement.unit;
  const struct unit *known = known_unit(unit);
  Class class = dimension(unit);
  if (!class || self.unitOptions & NSMeasurementFormatterUnitOptionsProvidedUnit) {
    return unit;
  }
  BOOL natural = (self.unitOptions & NSMeasurementFormatterUnitOptionsNaturalScale) != 0;
  double base = [((NSDimension *) unit).converter baseUnitValueFromValue:measurement.doubleValue];
  NSString *region_ = region(self.locale);
  BOOL american = [region_ isEqualToString:@"US"], miles = american || [region_ isEqualToString:@"GB"];
  if (class == NSUnitLength.class) {
    if (miles) {
      return natural ? SCALE((@[NSUnitLength.inches, NSUnitLength.feet, NSUnitLength.yards, NSUnitLength.miles]), 1.9812, 274.32, 804.672) : NSUnitLength.miles;
    }
    return natural ? SCALE((@[NSUnitLength.millimeters, NSUnitLength.meters, NSUnitLength.kilometers]), 0.001, 1000) : NSUnitLength.kilometers;
  } else if (class == NSUnitMass.class) {
    if (american) {
      return natural ? SCALE((@[NSUnitMass.ounces, NSUnitMass.poundsMass, NSUnitMass.shortTons]), 0.4082328, 453.592) : NSUnitMass.poundsMass;
    } else if ([region_ isEqualToString:@"GB"]) {
      return known && known->number != -1 ? unit : NSUnitMass.kilograms;
    }
    return natural ? SCALE((@[NSUnitMass.grams, NSUnitMass.kilograms]), 0.001) : NSUnitMass.kilograms;
  } else if (class == NSUnitVolume.class) {
    if (american) {
      return natural ? SCALE((@[NSUnitVolume.fluidOunces, NSUnitVolume.cups, NSUnitVolume.quarts, NSUnitVolume.gallons]), 0.12, 1.92, 3.6) : NSUnitVolume.gallons;
    }
    return natural ? SCALE((@[NSUnitVolume.centiliters, NSUnitVolume.liters, NSUnitVolume.kiloliters]), 0.001, 1000) : NSUnitVolume.liters;
  } else if (class == NSUnitEnergy.class) {
    if (one_of(region_, @"AU NZ")) {
      return natural ? SCALE((@[NSUnitEnergy.joules, NSUnitEnergy.kilojoules]), 1000) : NSUnitEnergy.kilojoules;
    }
    return natural ? SCALE((@[NSUnitEnergy.calories, NSUnitEnergy.kilocalories]), 4184)
        : one_of(region_, @"AE BR CA IL SA TW US") ? NSUnitEnergy.foodcalories : NSUnitEnergy.kilocalories;
  } else if (class == NSUnitPressure.class) {
    return american ? NSUnitPressure.inchesOfMercury
        : natural ? SCALE((@[NSUnitPressure.newtonsPerMetersSquared, NSUnitPressure.kilopascals]), 1000) : NSUnitPressure.hectopascals;
  } else if (class == NSUnitSpeed.class) {
    return miles ? NSUnitSpeed.milesPerHour : NSUnitSpeed.kilometersPerHour;
  } else if (class == NSUnitTemperature.class) {
    return one_of(region_, @"BS BZ KY PR PW US") ? NSUnitTemperature.fahrenheit : NSUnitTemperature.celsius;
  } else if (class == NSUnitFuelEfficiency.class) {
    return american ? NSUnitFuelEfficiency.milesPerGallon
        : one_of(region_, @"CA GB") ? NSUnitFuelEfficiency.milesPerImperialGallon : NSUnitFuelEfficiency.litersPer100Kilometers;
  } else if (class == NSUnitDuration.class) {
    return natural ? SCALE((@[NSUnitDuration.seconds, NSUnitDuration.minutes, NSUnitDuration.hours]), 60, 3600) : NSUnitDuration.seconds;
  } else if (natural && class == NSUnitElectricCurrent.class) {
    return SCALE((@[NSUnitElectricCurrent.milliamperes, NSUnitElectricCurrent.amperes, NSUnitElectricCurrent.kiloamperes]), 0.001, 1000);
  } else if (natural && class == NSUnitElectricPotentialDifference.class) {
    return SCALE((@[NSUnitElectricPotentialDifference.millivolts, NSUnitElectricPotentialDifference.volts, NSUnitElectricPotentialDifference.kilovolts]), 0.001, 1000);
  } else if (natural && class == NSUnitElectricResistance.class) {
    return SCALE((@[NSUnitElectricResistance.milliohms, NSUnitElectricResistance.ohms, NSUnitElectricResistance.kiloohms]), 0.001, 1000);
  } else if (natural && class == NSUnitFrequency.class) {
    return SCALE((@[NSUnitFrequency.millihertz, NSUnitFrequency.hertz, NSUnitFrequency.kilohertz]), 0.001, 1000);
  } else if (natural && class == NSUnitPower.class && ![unit isEqual:NSUnitPower.horsepower]) {
    return SCALE((@[NSUnitPower.milliwatts, NSUnitPower.watts, NSUnitPower.kilowatts]), 0.001, 1000);
  } else if (natural && class == NSUnitInformationStorage.class && ![unit isEqual:NSUnitInformationStorage.bits]) {
    return SCALE((@[NSUnitInformationStorage.bytes, NSUnitInformationStorage.kilobytes, NSUnitInformationStorage.megabytes, NSUnitInformationStorage.gigabytes,
                    NSUnitInformationStorage.terabytes, NSUnitInformationStorage.petabytes, NSUnitInformationStorage.exabytes, NSUnitInformationStorage.zettabytes,
                    NSUnitInformationStorage.yottabytes]), 999.5, 9.995e5, 9.9995e8, 9.99995e11, 9.99995e14, 9.99995e17, 9.99995e20, 9.99995e23);
  } else if (natural && class == NSUnitArea.class && (known->number == -1 || [unit.symbol hasSuffix:@"m²"] || [unit isEqual:NSUnitArea.hectares])) {
    return SCALE((@[NSUnitArea.squareCentimeters, NSUnitArea.squareMeters, NSUnitArea.squareKilometers]), 0.001, 1000);
  }
  return !known || known->number == -1 ? [class baseUnit] : unit;
}
- (NSString *)stringFromMeasurement:(NSMeasurement *)measurement {
  NSMeasurement *shown = [measurement measurementByConvertingToUnit:[self usual:measurement]];
  if (self.unitOptions & NSMeasurementFormatterUnitOptionsTemperatureWithoutUnit && dimension(shown.unit) == NSUnitTemperature.class) {
    return [[self.numberFormatter stringFromNumber:@(shown.doubleValue)] stringByAppendingString:@"°"];
  }
  return unit_string(shown.doubleValue, shown.unit, self.unitStyle, self.numberFormatter);
}
- (NSString *)stringFromUnit:(NSUnit *)unit {
  return unit_name(unit, self.unitStyle, self.locale, 2);
}
- (NSString *)stringForObjectValue:(id)object {
  return [object isKindOfClass:NSMeasurement.class] ? [self stringFromMeasurement:object] : nil;
}
SETTINGS(@"unitOptions", @"unitStyle", @"locale", @"numberFormatter")
@end

@implementation NSByteCountFormatter (NewerMeasurements)
- (NSString *)stringFromMeasurement:(NSMeasurement<NSUnitInformationStorage *> *)measurement {
  return [self stringFromByteCount:llround([measurement measurementByConvertingToUnit:NSUnitInformationStorage.bytes].doubleValue)];
}
+ (NSString *)stringFromMeasurement:(NSMeasurement<NSUnitInformationStorage *> *)measurement countStyle:(NSByteCountFormatterCountStyle)countStyle {
  return [self stringFromByteCount:llround([measurement measurementByConvertingToUnit:NSUnitInformationStorage.bytes].doubleValue) countStyle:countStyle];
}
@end

/** The three old formatters have numbers for their units. */
static NSUnit *numbered(NSInteger unit) {
  switch (unit) {
    case NSLengthFormatterUnitMillimeter: return NSUnitLength.millimeters;
    case NSLengthFormatterUnitCentimeter: return NSUnitLength.centimeters;
    case NSLengthFormatterUnitInch: return NSUnitLength.inches;
    case NSLengthFormatterUnitFoot: return NSUnitLength.feet;
    case NSLengthFormatterUnitYard: return NSUnitLength.yards;
    case NSLengthFormatterUnitMile: return NSUnitLength.miles;
    case NSMassFormatterUnitOunce: return NSUnitMass.ounces;
    case NSMassFormatterUnitPound: return NSUnitMass.poundsMass;
    case NSMassFormatterUnitStone: return NSUnitMass.stones;
    case NSEnergyFormatterUnitCalorie: return NSUnitEnergy.calories;
    case NSEnergyFormatterUnitKilocalorie: return NSUnitEnergy.kilocalories;
    default: return nil;
  }
}
static NSUnit *length_unit(NSLengthFormatterUnit unit) {
  return unit == NSLengthFormatterUnitMeter ? NSUnitLength.meters : unit == NSLengthFormatterUnitKilometer ? NSUnitLength.kilometers : numbered(unit);
}
static NSUnit *mass_unit(NSMassFormatterUnit unit) {
  return unit == NSMassFormatterUnitGram ? NSUnitMass.grams : unit == NSMassFormatterUnitKilogram ? NSUnitMass.kilograms : numbered(unit);
}
static NSUnit *energy_unit(NSEnergyFormatterUnit unit) {
  return unit == NSEnergyFormatterUnitJoule ? NSUnitEnergy.joules : unit == NSEnergyFormatterUnitKilojoule ? NSUnitEnergy.kilojoules : numbered(unit);
}
static BOOL american(NSNumberFormatter *formatter) {
  return one_of(region(formatter.locale), @"LR MM US");
}
/** The name alone, which the short style has without the signs that numbers have there, as "lb" and not "#". */
static NSString *name_alone(double value, NSUnit *unit, NSFormattingUnitStyle style, NSNumberFormatter *formatter) {
  if (style != NSFormattingUnitStyleLong && [unit isEqual:NSUnitMass.poundsMass]) {
    style = NSFormattingUnitStyleMedium;
  }
  NSString *text = unit_name(unit, style, formatter.locale, value == 1 ? 0 : 1);
  return [[text stringByReplacingOccurrencesOfString:@"%" withString:@""] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
}

#define OLD_FORMATTER(fromBase, UnitType, unitOf) \
@synthesize numberFormatter = _numberFormatter, unitStyle = _unitStyle; \
- (instancetype)init { \
  self = [super init]; \
  _numberFormatter = decimal(); \
  _unitStyle = NSFormattingUnitStyleMedium; \
  return self; \
} \
- (NSNumberFormatter *)numberFormatter { \
  return _numberFormatter; \
} \
- (void)setNumberFormatter:(NSNumberFormatter *)numberFormatter { \
  _numberFormatter = [numberFormatter copy] ?: decimal(); \
} \
- (NSString *)stringFromValue:(double)value unit:(UnitType)unit { \
  return unit_string(value, [self shown:unitOf(unit)], self.unitStyle, self.numberFormatter); \
} \
- (NSString *)unitStringFromValue:(double)value unit:(UnitType)unit { \
  return name_alone(value, [self shown:unitOf(unit)], self.unitStyle, self.numberFormatter); \
} \
- (NSString *)stringForObjectValue:(id)object { \
  return [object isKindOfClass:NSNumber.class] ? [self fromBase:[object doubleValue]] : nil; \
} \
- (BOOL)getObjectValue:(out id *)object forString:(NSString *)string errorDescription:(out NSString **)error { \
  return NO; \
}

@implementation NSMassFormatter
OLD_FORMATTER(stringFromKilograms, NSMassFormatterUnit, mass_unit)
- (NSUnit *)shown:(NSUnit *)unit {
  return unit;
}
static double mass(double kilograms, BOOL american, NSMassFormatterUnit *unit) {
  double size = fabs(kilograms);
  if (american) {
    *unit = size * 2.2046226218 >= 1 || size == 0 ? NSMassFormatterUnitPound : NSMassFormatterUnitOunce;
    return *unit == NSMassFormatterUnitPound ? kilograms * 2.2046226218 : kilograms * 35.2739619496;
  }
  *unit = size > 1 || size == 0 ? NSMassFormatterUnitKilogram : NSMassFormatterUnitGram;
  return *unit == NSMassFormatterUnitKilogram ? kilograms : kilograms * 1000;
}
- (NSString *)stringFromKilograms:(double)numberInKilograms {
  NSMassFormatterUnit unit;
  double value = mass(numberInKilograms, american(self.numberFormatter), &unit);
  return [self stringFromValue:value unit:unit];
}
- (NSString *)unitStringFromKilograms:(double)numberInKilograms usedUnit:(NSMassFormatterUnit *)unitp {
  NSMassFormatterUnit unit;
  double value = mass(numberInKilograms, american(self.numberFormatter), &unit);
  if (unitp) {
    *unitp = unit;
  }
  return [self unitStringFromValue:value unit:unit];
}
SETTINGS(@"numberFormatter", @"unitStyle", @"forPersonMassUse")
@end

@implementation NSLengthFormatter
OLD_FORMATTER(stringFromMeters, NSLengthFormatterUnit, length_unit)
- (NSUnit *)shown:(NSUnit *)unit {
  return unit;
}
static double length(double meters, BOOL american, NSLengthFormatterUnit *unit) {
  static const struct { NSLengthFormatterUnit unit; double factor; } old[] = {
      { NSLengthFormatterUnitMile, 0.00062137 }, { NSLengthFormatterUnitYard, 1.0936 }, { NSLengthFormatterUnitFoot, 3.28084 }, { NSLengthFormatterUnitInch, 39.3701 }
  }, metric[] = {
      { NSLengthFormatterUnitKilometer, 0.001 }, { NSLengthFormatterUnitMeter, 1 }, { NSLengthFormatterUnitCentimeter, 100 }, { NSLengthFormatterUnitMillimeter, 1000 }
  };
  double size = fabs(meters);
  int i = 0;
  if (american) {
    while (i < 3 && size * old[i].factor < 1) {
      i++;
    }
    i = size == 0 ? 1 : i;
    *unit = old[i].unit;
    return meters * old[i].factor;
  }
  while (i < 3 && size * metric[i].factor <= 1) {
    i++;
  }
  *unit = metric[i].unit;
  return meters * metric[i].factor;
}
- (NSString *)stringFromMeters:(double)numberInMeters {
  NSLengthFormatterUnit unit;
  if (!self.forPersonHeightUse) {
    double value = length(numberInMeters, american(self.numberFormatter), &unit);
    return [self stringFromValue:value unit:unit];
  } else if (!american(self.numberFormatter)) {
    return [self stringFromValue:numberInMeters * 100 unit:NSLengthFormatterUnitCentimeter];
  }
  double inches = numberInMeters * 3.28084 * 12;
  double feet = trunc(inches / 12 + 1e-9);
  NSString *first = [self stringFromValue:feet unit:NSLengthFormatterUnitFoot];
  NSString *second = [self stringFromValue:fabs(inches - feet * 12) unit:NSLengthFormatterUnitInch];
  return [@[first, second] componentsJoinedByString:self.unitStyle == NSFormattingUnitStyleShort ? @" " : @", "];
}
- (NSString *)unitStringFromMeters:(double)numberInMeters usedUnit:(NSLengthFormatterUnit *)unitp {
  NSLengthFormatterUnit unit;
  double value = length(numberInMeters, american(self.numberFormatter), &unit);
  if (unitp) {
    *unitp = unit;
  }
  return [self unitStringFromValue:value unit:unit];
}
SETTINGS(@"numberFormatter", @"unitStyle", @"forPersonHeightUse")
@end

@implementation NSEnergyFormatter
OLD_FORMATTER(stringFromJoules, NSEnergyFormatterUnit, energy_unit)
/** The energy of food is in the calories that are written with a capital. */
- (NSUnit *)shown:(NSUnit *)unit {
  return self.forFoodEnergyUse && [unit isEqual:NSUnitEnergy.kilocalories] ? NSUnitEnergy.foodcalories : unit;
}
static double energy(double joules, BOOL american, NSEnergyFormatterUnit *unit) {
  double size = fabs(joules);
  if (american) {
    BOOL large = size > 4184 || size == 0;
    *unit = large ? NSEnergyFormatterUnitKilocalorie : NSEnergyFormatterUnitCalorie;
    return joules / (large ? 4184 : 4.184);
  }
  BOOL large = size > 1000 || size == 0;
  *unit = large ? NSEnergyFormatterUnitKilojoule : NSEnergyFormatterUnitJoule;
  return large ? joules / 1000 : joules;
}
- (NSString *)stringFromJoules:(double)numberInJoules {
  NSEnergyFormatterUnit unit;
  double value = energy(numberInJoules, american(self.numberFormatter), &unit);
  return [self stringFromValue:value unit:unit];
}
- (NSString *)unitStringFromJoules:(double)numberInJoules usedUnit:(NSEnergyFormatterUnit *)unitp {
  NSEnergyFormatterUnit unit;
  double value = energy(numberInJoules, american(self.numberFormatter), &unit);
  if (unitp) {
    *unitp = unit;
  }
  return [self unitStringFromValue:value unit:unit];
}
SETTINGS(@"numberFormatter", @"unitStyle", @"forFoodEnergyUse")
@end
