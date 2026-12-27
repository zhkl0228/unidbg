// The units that newer systems have, sampled from iOS 27.2: the symbols and factors from the objects, the names from NSMeasurementFormatter.
// UNIT(class, name, symbol, factor to the base unit, constant, number in archives, for the locales en_US and zh_CN: short, medium, long names)
// where a name is "with 1|with other numbers|without a number" in English and "with a number|without one" in Chinese; % is the number.
// PLAIN is one that has no names, so that its symbol is shown. A factor below 0 is one of a reciprocal.

// Acceleration
UNIT(Acceleration, gravity, "g", 9.81, 0, 0,
     "%G|%Gs|g-force", "% G|% G|g-force", "% g-force|% g-force|g-force", "%G|G力", "%G|G力", "%G力|G力")
UNIT(Acceleration, metersPerSecondSquared, "m/s²", 1, 0, 1,
     "%m/s²|%m/s²|m/s²", "% m/s²|% m/s²|meters/sec²", "% meter per second squared|% meters per second squared|meters per second squared", "%米/秒²|米/秒²", "%米/秒²|米/秒²", "每平方秒%米|米/秒²")
// Angle
UNIT(Angle, arcMinutes, "ʹ", 0.016667, 0, 257,
     "%′|%′|arcmin", "% arcmin|% arcmins|arcmins", "% arcminute|% arcminutes|arcminutes", "%′|弧分", "%弧分|弧分", "%弧分|弧分")
UNIT(Angle, arcSeconds, "ʺ", 0.00027778, 0, 258,
     "%″|%″|arcsec", "% arcsec|% arcsecs|arcsecs", "% arcsecond|% arcseconds|arcseconds", "%″|弧秒", "%弧秒|弧秒", "%弧秒|弧秒")
UNIT(Angle, degrees, "°", 1, 0, 256,
     "%°|%°|deg", "% deg|% deg|degrees", "% degree|% degrees|degrees", "%°|度", "%°|度", "%度|度")
PLAIN(Angle, gradians, "grad", 0.9, 0)
UNIT(Angle, radians, "rad", 57.29577951308232, 0, 259,
     "%rad|%rad|rad", "% rad|% rad|radians", "% radian|% radians|radians", "%弧度|弧度", "%弧度|弧度", "%弧度|弧度")
UNIT(Angle, revolutions, "rev", 360, 0, 260,
     "%rev|%rev|rev", "% rev|% rev|rev", "% revolution|% revolutions|revolutions", "%转|转", "%转|转", "%转|转")
// Area
UNIT(Area, acres, "ac", 4046.8564224, 0, 516,
     "%ac|%ac|acre", "% ac|% ac|acres", "% acre|% acres|acres", "%ac|英亩", "%英亩|英亩", "%英亩|英亩")
PLAIN(Area, ares, "a", 100, 0)
UNIT(Area, hectares, "ha", 10000, 0, 517,
     "%ha|%ha|hectare", "% ha|% ha|hectares", "% hectare|% hectares|hectares", "%ha|公顷", "%公顷|公顷", "%公顷|公顷")
UNIT(Area, squareCentimeters, "cm²", 0.0001, 0, 518,
     "%cm²|%cm²|cm²", "% cm²|% cm²|cm²", "% square centimeter|% square centimeters|square centimeters", "%cm²|cm²", "%平方厘米|平方厘米", "%平方厘米|平方厘米")
UNIT(Area, squareFeet, "ft²", 0.09290304, 0, 514,
     "%ft²|%ft²|ft²", "% sq ft|% sq ft|sq feet", "% square foot|% square feet|square feet", "%ft²|ft²", "%平方英尺|平方英尺", "%平方英尺|平方英尺")
UNIT(Area, squareInches, "in²", 0.00064516, 0, 519,
     "%in²|%in²|in²", "% in²|% in²|inches²", "% square inch|% square inches|square inches", "%in²|in²", "%平方英寸|平方英寸", "%平方英寸|平方英寸")
UNIT(Area, squareKilometers, "km²", 1000000, 0, 513,
     "%km²|%km²|km²", "% km²|% km²|km²", "% square kilometer|% square kilometers|square kilometers", "%km²|km²", "%平方公里|平方公里", "%平方公里|平方公里")
PLAIN(Area, squareMegameters, "Mm²", 1000000000000, 0)
UNIT(Area, squareMeters, "m²", 1, 0, 512,
     "%m²|%m²|meters²", "% m²|% m²|meters²", "% square meter|% square meters|square meters", "%m²|平方米", "%平方米|平方米", "%平方米|平方米")
PLAIN(Area, squareMicrometers, "µm²", 1e-12, 0)
UNIT(Area, squareMiles, "mi²", 2589988.110336, 0, 515,
     "%mi²|%mi²|mi²", "% sq mi|% sq mi|sq miles", "% square mile|% square miles|square miles", "%mi²|mi²", "%平方英里|平方英里", "%平方英里|平方英里")
PLAIN(Area, squareMillimeters, "mm²", 1e-06, 0)
PLAIN(Area, squareNanometers, "nm²", 1e-18, 0)
UNIT(Area, squareYards, "yd²", 0.83612736, 0, 520,
     "%yd²|%yd²|yd²", "% yd²|% yd²|yards²", "% square yard|% square yards|square yards", "%yd²|yd²", "%平方码|平方码", "%平方码|平方码")
// ConcentrationMass
PLAIN(ConcentrationMass, gramsPerLiter, "g/L", 1, 0)
UNIT(ConcentrationMass, milligramsPerDeciliter, "mg/dL", 0.01, 0, 4609,
     "% mg/dL|% mg/dL|mg/dL", "% mg/dL|% mg/dL|mg/dL", "% milligrams per deciliter|% milligrams per deciliter|milligrams per deciliter", "% mg/dL|毫克/分升", "% mg/dL|毫克/分升", "% 毫克/分升|毫克/分升")
// Dispersion
UNIT(Dispersion, partsPerMillion, "ppm", 1, 0, 4611,
     "%ppm|%ppm|ppm", "% ppm|% ppm|parts/million", "% part per million|% parts per million|parts per million", "%ppm|ppm", "%ppm|ppm", "百万分之%|ppm")
// Duration
UNIT(Duration, hours, "hr", 3600, 0, 1028,
     "%h|%h|hour", "% hr|% hr|hours", "% hour|% hours|hours", "%小时|小时", "%小时|小时", "%小时|小时")
UNIT(Duration, microseconds, "µs", 1e-06, 0, 1032,
     "%μs|%μs|μsec", "% μs|% μs|μsecs", "% microsecond|% microseconds|microseconds", "%μs|μs", "%微秒|微秒", "%微秒|微秒")
UNIT(Duration, milliseconds, "ms", 0.001, 0, 1031,
     "%ms|%ms|msec", "% ms|% ms|millisecs", "% millisecond|% milliseconds|milliseconds", "%ms|毫秒", "%毫秒|毫秒", "%毫秒|毫秒")
UNIT(Duration, minutes, "min", 60, 0, 1029,
     "%m|%m|min", "% min|% min|min", "% minute|% minutes|minutes", "%分钟|分钟", "%分钟|分钟", "%分钟|分钟")
UNIT(Duration, nanoseconds, "ns", 1e-09, 0, 1033,
     "%ns|%ns|ns", "% ns|% ns|nanosecs", "% nanosecond|% nanoseconds|nanoseconds", "%ns|纳秒", "%纳秒|纳秒", "%纳秒|纳秒")
PLAIN(Duration, picoseconds, "ps", 1e-12, 0)
UNIT(Duration, seconds, "s", 1, 0, 1030,
     "%s|%s|sec", "% sec|% sec|secs", "% second|% seconds|seconds", "%秒|秒", "%秒|秒", "%秒钟|秒钟")
// ElectricCharge
PLAIN(ElectricCharge, ampereHours, "Ah", 3600, 0)
PLAIN(ElectricCharge, coulombs, "C", 1, 0)
PLAIN(ElectricCharge, kiloampereHours, "kAh", 3600000, 0)
PLAIN(ElectricCharge, megaampereHours, "MAh", 3600000000, 0)
PLAIN(ElectricCharge, microampereHours, "µAh", 0.0036, 0)
PLAIN(ElectricCharge, milliampereHours, "mAh", 3.6, 0)
// ElectricCurrent
UNIT(ElectricCurrent, amperes, "A", 1, 0, 3840,
     "%A|%A|amp", "% A|% A|amps", "% ampere|% amperes|amperes", "%A|A", "% A|A", "%安培|安培")
PLAIN(ElectricCurrent, kiloamperes, "kA", 1000, 0)
PLAIN(ElectricCurrent, megaamperes, "MA", 1000000, 0)
PLAIN(ElectricCurrent, microamperes, "µA", 1e-06, 0)
UNIT(ElectricCurrent, milliamperes, "mA", 0.001, 0, 3841,
     "%mA|%mA|mA", "% mA|% mA|milliamps", "% milliampere|% milliamperes|milliamperes", "%mA|mA", "% mA|mA", "%毫安|毫安")
// ElectricPotentialDifference
PLAIN(ElectricPotentialDifference, kilovolts, "kV", 1000, 0)
PLAIN(ElectricPotentialDifference, megavolts, "MV", 1000000, 0)
PLAIN(ElectricPotentialDifference, microvolts, "µV", 1e-06, 0)
PLAIN(ElectricPotentialDifference, millivolts, "mV", 0.001, 0)
UNIT(ElectricPotentialDifference, volts, "V", 1, 0, 3843,
     "%V|%V|volt", "% V|% V|volts", "% volt|% volts|volts", "%V|V", "% V|V", "%伏特|伏特")
// ElectricResistance
PLAIN(ElectricResistance, kiloohms, "kΩ", 1000, 0)
PLAIN(ElectricResistance, megaohms, "MΩ", 1000000, 0)
PLAIN(ElectricResistance, microohms, "µΩ", 1e-06, 0)
PLAIN(ElectricResistance, milliohms, "mΩ", 0.001, 0)
UNIT(ElectricResistance, ohms, "Ω", 1, 0, 3842,
     "%Ω|%Ω|ohm", "% Ω|% Ω|ohms", "% ohm|% ohms|ohms", "%Ω|Ω", "% Ω|Ω", "%欧姆|欧姆")
// Energy
UNIT(Energy, calories, "cal", 4.184, 0, 3072,
     "%cal|%cal|cal", "% cal|% cal|cal", "% calorie|% calories|calories", "%cal|cal", "%卡|卡", "%卡路里|卡路里")
UNIT(Energy, foodcalories, "C", 4184, 0, 3073,
     "%Cal|%Cal|Cal", "% Cal|% Cal|Cal", "% Calorie|% Calories|Calories", "%Cal|Cal", "% Cal|大卡", "%大卡|大卡")
UNIT(Energy, joules, "J", 1, 0, 3074,
     "%J|%J|joule", "% J|% J|joules", "% joule|% joules|joules", "%J|焦耳", "%焦耳|焦耳", "%焦耳|焦耳")
UNIT(Energy, kilocalories, "kCal", 4184, 0, 3075,
     "%kcal|%kcal|kcal", "% kcal|% kcal|kcal", "% kilocalorie|% kilocalories|kilocalories", "%kcal|kcal", "%千卡|千卡", "%千卡|千卡")
UNIT(Energy, kilojoules, "kJ", 1000, 0, 3076,
     "%kJ|%kJ|kJ", "% kJ|% kJ|kilojoule", "% kilojoule|% kilojoules|kilojoules", "%kJ|kJ", "%千焦|千焦", "%千焦|千焦")
UNIT(Energy, kilowattHours, "kWh", 3600000, 0, 3077,
     "%kWh|%kWh|kWh", "% kWh|% kWh|kW-hour", "% kilowatt hour|% kilowatt-hours|kilowatt-hours", "%kWh|kWh", "%千瓦时|千瓦时", "%千瓦时|千瓦时")
// Frequency
PLAIN(Frequency, framesPerSecond, "fps", 1, 0)
UNIT(Frequency, gigahertz, "GHz", 1000000000, 0, 4099,
     "%GHz|%GHz|GHz", "% GHz|% GHz|GHz", "% gigahertz|% gigahertz|gigahertz", "%GHz|GHz", "% GHz|GHz", "%吉赫|吉赫")
UNIT(Frequency, hertz, "Hz", 1, 0, 4096,
     "%Hz|%Hz|Hz", "% Hz|% Hz|Hz", "% hertz|% hertz|hertz", "%Hz|Hz", "% Hz|Hz", "%赫兹|赫兹")
UNIT(Frequency, kilohertz, "kHz", 1000, 0, 4097,
     "%kHz|%kHz|kHz", "% kHz|% kHz|kHz", "% kilohertz|% kilohertz|kilohertz", "%kHz|kHz", "% kHz|kHz", "%千赫|千赫")
UNIT(Frequency, megahertz, "MHz", 1000000, 0, 4098,
     "%MHz|%MHz|MHz", "% MHz|% MHz|MHz", "% megahertz|% megahertz|megahertz", "%MHz|MHz", "% MHz|MHz", "%兆赫|兆赫")
PLAIN(Frequency, microhertz, "µHz", 1e-06, 0)
PLAIN(Frequency, millihertz, "mHz", 0.001, 0)
PLAIN(Frequency, nanohertz, "nHz", 1e-09, 0)
PLAIN(Frequency, terahertz, "THz", 1000000000000, 0)
// FuelEfficiency
UNIT(FuelEfficiency, litersPer100Kilometers, "L/100km", 1, 0, 3330,
     "%L/100km|%L/100km|L/100km", "% L/100 km|% L/100 km|L/100 km", "% liter per 100 kilometers|% liters per 100 kilometers|liters per 100 kilometers", "%L/100km|升/100千米", "%升/100千米|升/100千米", "%升/100千米|升/100千米")
UNIT(FuelEfficiency, milesPerGallon, "mpg", -235.215, 58.80375, 3329,
     "%mpg|%mpg|mpg", "% mpg|% mpg|miles/gal", "% mile per gallon|% miles per gallon|miles per gallon", "%mpg|英里/加仑", "%英里/加仑|英里/加仑", "每加仑%英里|英里/加仑")
UNIT(FuelEfficiency, milesPerImperialGallon, "mpg", -282.481, 70.62025, 3331,
     "%m/gUK|%m/gUK|mpg UK", "% mpg Imp.|% mpg Imp.|miles/gal Imp.", "% mile per Imp. gallon|% miles per Imp. gallon|miles per Imp. gallon", "%m/gUK|英里/英制加仑", "%英里/英制加仑|英里/英制加仑", "每英制加仑%英里|英里/英制加仑")
// Illuminance
UNIT(Illuminance, lux, "lx", 1, 0, 4352,
     "%lx|%lx|lux", "% lx|% lx|lux", "% lux|% lux|lux", "%lx|勒克斯", "%勒克斯|勒克斯", "%勒克斯|勒克斯")
// InformationStorage
UNIT(InformationStorage, bits, "bit", 0.125, 0, 3584,
     "%bit|%bit|bit", "% bit|% bit|bit", "% bit|% bits|bits", "% b|b", "% b|b", "%比特|比特")
UNIT(InformationStorage, bytes, "B", 1, 0, 3585,
     "%B|%B|byte", "% byte|% byte|byte", "% byte|% bytes|bytes", "% B|B", "% B|B", "%字节|字节")
PLAIN(InformationStorage, exabits, "Eb", 1.25e+17, 0)
PLAIN(InformationStorage, exabytes, "EB", 1e+18, 0)
PLAIN(InformationStorage, exbibits, "Eib", 1.4411518807585587e+17, 0)
PLAIN(InformationStorage, exbibytes, "EiB", 1.152921504606847e+18, 0)
PLAIN(InformationStorage, gibibits, "Gib", 134217728, 0)
PLAIN(InformationStorage, gibibytes, "GiB", 1073741824, 0)
UNIT(InformationStorage, gigabits, "Gb", 125000000, 0, 3586,
     "%Gb|%Gb|Gbit", "% Gb|% Gb|Gbit", "% gigabit|% gigabits|gigabits", "% Gb|Gb", "% Gb|Gb", "%吉比特|吉比特")
UNIT(InformationStorage, gigabytes, "GB", 1000000000, 0, 3587,
     "%GB|%GB|GB", "% GB|% GB|GByte", "% gigabyte|% gigabytes|gigabytes", "% GB|GB", "% GB|GB", "%吉字节|吉字节")
PLAIN(InformationStorage, kibibits, "Kib", 128, 0)
PLAIN(InformationStorage, kibibytes, "KiB", 1024, 0)
UNIT(InformationStorage, kilobits, "kb", 125, 0, 3588,
     "%kb|%kb|kbit", "% kb|% kb|kbit", "% kilobit|% kilobits|kilobits", "% kb|kb", "% kb|kb", "%千比特|千比特")
UNIT(InformationStorage, kilobytes, "kB", 1000, 0, 3589,
     "%kB|%kB|kB", "% kB|% kB|kByte", "% kilobyte|% kilobytes|kilobytes", "% kB|kB", "% kB|kB", "%千字节|千字节")
PLAIN(InformationStorage, mebibits, "Mib", 131072, 0)
PLAIN(InformationStorage, mebibytes, "MiB", 1048576, 0)
UNIT(InformationStorage, megabits, "Mb", 125000, 0, 3590,
     "%Mb|%Mb|Mbit", "% Mb|% Mb|Mbit", "% megabit|% megabits|megabits", "% Mb|Mb", "% Mb|Mb", "%兆比特|兆比特")
UNIT(InformationStorage, megabytes, "MB", 1000000, 0, 3591,
     "%MB|%MB|MB", "% MB|% MB|MByte", "% megabyte|% megabytes|megabytes", "% MB|MB", "% MB|MB", "%兆字节|兆字节")
PLAIN(InformationStorage, nibbles, "nibble", 0.5, 0)
PLAIN(InformationStorage, pebibits, "Pib", 140737488355328, 0)
PLAIN(InformationStorage, pebibytes, "PiB", 1125899906842624, 0)
PLAIN(InformationStorage, petabits, "Pb", 125000000000000, 0)
UNIT(InformationStorage, petabytes, "PB", 1000000000000000, 0, 3594,
     "%PB|%PB|PB", "% PB|% PB|PByte", "% petabyte|% petabytes|petabytes", "% PB|PB", "% PB|PB", "%拍字节|拍字节")
PLAIN(InformationStorage, tebibits, "Tib", 137438953472, 0)
PLAIN(InformationStorage, tebibytes, "TiB", 1099511627776, 0)
UNIT(InformationStorage, terabits, "Tb", 125000000000, 0, 3592,
     "%Tb|%Tb|Tbit", "% Tb|% Tb|Tbit", "% terabit|% terabits|terabits", "% Tb|Tb", "% Tb|Tb", "%太比特|太比特")
UNIT(InformationStorage, terabytes, "TB", 1000000000000, 0, 3593,
     "%TB|%TB|TB", "% TB|% TB|TByte", "% terabyte|% terabytes|terabytes", "% TB|TB", "% TB|TB", "%太字节|太字节")
PLAIN(InformationStorage, yobibits, "Yib", 1.5111572745182865e+23, 0)
PLAIN(InformationStorage, yobibytes, "YiB", 1.2089258196146292e+24, 0)
PLAIN(InformationStorage, yottabits, "Yb", 1.25e+23, 0)
PLAIN(InformationStorage, yottabytes, "YB", 1e+24, 0)
PLAIN(InformationStorage, zebibits, "Zib", 1.4757395258967641e+20, 0)
PLAIN(InformationStorage, zebibytes, "ZiB", 1.1805916207174113e+21, 0)
PLAIN(InformationStorage, zettabits, "Zb", 1.25e+20, 0)
PLAIN(InformationStorage, zettabytes, "ZB", 1e+21, 0)
// Length
UNIT(Length, astronomicalUnits, "ua", 149597870700, 0, 1296,
     "%au|%au|au", "% au|% au|au", "% astronomical unit|% astronomical units|astronomical units", "%au|au", "%天文单位|天文单位", "%天文单位|天文单位")
UNIT(Length, centimeters, "cm", 0.01, 0, 1281,
     "%cm|%cm|cm", "% cm|% cm|cm", "% centimeter|% centimeters|centimeters", "%厘米|厘米", "%厘米|厘米", "%厘米|厘米")
PLAIN(Length, decameters, "dam", 10, 0)
UNIT(Length, decimeters, "dm", 0.1, 0, 1290,
     "%dm|%dm|dm", "% dm|% dm|dm", "% decimeter|% decimeters|decimeters", "%dm|dm", "%分米|分米", "%分米|分米")
UNIT(Length, fathoms, "ftm", 1.8288, 0, 1294,
     "%fth|%fth|fathom", "% fth|% fth|fathoms", "% fathom|% fathoms|fathoms", "%fth|英寻", "%英寻|英寻", "%英寻|英寻")
UNIT(Length, feet, "ft", 0.3048, 0, 1285,
     "%′|%′|ft", "% ft|% ft|feet", "% foot|% feet|feet", "%′|ft", "%英尺|英尺", "%英尺|英尺")
UNIT(Length, furlongs, "fur", 201.168, 0, 1295,
     "%fur|%fur|furlong", "% fur|% fur|furlongs", "% furlong|% furlongs|furlongs", "%fur|弗隆", "%弗隆|弗隆", "%弗隆|弗隆")
PLAIN(Length, hectometers, "hm", 100, 0)
UNIT(Length, inches, "in", 0.0254, 0, 1286,
     "%″|%″|in", "% in|% in|inches", "% inch|% inches|inches", "%″|in", "%英寸|英寸", "%英寸|英寸")
UNIT(Length, kilometers, "km", 1000, 0, 1282,
     "%km|%km|km", "% km|% km|km", "% kilometer|% kilometers|kilometers", "%公里|公里", "%公里|公里", "%公里|公里")
UNIT(Length, lightyears, "ly", 9460730472580800, 0, 1289,
     "%ly|%ly|ly", "% ly|% ly|light yrs", "% light year|% light years|light years", "%ly|ly", "%光年|光年", "%光年|光年")
PLAIN(Length, megameters, "Mm", 1000000, 0)
UNIT(Length, meters, "m", 1, 0, 1280,
     "%m|%m|meter", "% m|% m|meters", "% meter|% meters|meters", "%米|米", "%米|米", "%米|米")
UNIT(Length, micrometers, "µm", 1e-06, 0, 1291,
     "%μm|%μm|μm", "% μm|% μm|μmeters", "% micrometer|% micrometers|micrometers", "%μm|μm", "%微米|微米", "%微米|微米")
UNIT(Length, miles, "mi", 1609.344, 0, 1287,
     "%mi|%mi|mi", "% mi|% mi|miles", "% mile|% miles|miles", "%mi|mi", "%英里|英里", "%英里|英里")
UNIT(Length, millimeters, "mm", 0.001, 0, 1283,
     "%mm|%mm|mm", "% mm|% mm|mm", "% millimeter|% millimeters|millimeters", "%毫米|毫米", "%毫米|毫米", "%毫米|毫米")
UNIT(Length, nanometers, "nm", 1e-09, 0, 1292,
     "%nm|%nm|nm", "% nm|% nm|nm", "% nanometer|% nanometers|nanometers", "%nm|nm", "%纳米|纳米", "%纳米|纳米")
UNIT(Length, nauticalMiles, "NM", 1852, 0, 1293,
     "%nmi|%nmi|nmi", "% nmi|% nmi|nmi", "% nautical mile|% nautical miles|nautical miles", "%nmi|nmi", "%海里|海里", "%海里|海里")
UNIT(Length, parsecs, "pc", 3.085677581491367e+16, 0, 1297,
     "%pc|%pc|parsec", "% pc|% pc|parsecs", "% parsec|% parsecs|parsecs", "%pc|秒差距", "%秒差距|秒差距", "%秒差距|秒差距")
UNIT(Length, picometers, "pm", 1e-12, 0, 1284,
     "%pm|%pm|pm", "% pm|% pm|pm", "% picometer|% picometers|picometers", "%pm|pm", "%皮米|皮米", "%皮米|皮米")
UNIT(Length, scandinavianMiles, "smi", 10000, 0, 1298,
     "%smi|%smi|smi", "% smi|% smi|smi", "% mile-scandinavian|% miles-scandinavian|miles-scandinavian", "%smi|smi", "%斯堪的纳维亚英里|斯堪的纳维亚英里", "%斯堪的纳维亚英里|斯堪的纳维亚英里")
UNIT(Length, yards, "yd", 0.9144, 0, 1288,
     "%yd|%yd|yd", "% yd|% yd|yards", "% yard|% yards|yards", "%码|码", "%码|码", "%码|码")
// Mass
UNIT(Mass, carats, "ct", 0.0002, 0, 1545,
     "%CD|%CD|carat", "% CD|% CD|carats", "% carat|% carats|carats", "%CD|克拉", "%克拉|克拉", "%克拉|克拉")
PLAIN(Mass, centigrams, "cg", 1e-05, 0)
PLAIN(Mass, decigrams, "dg", 0.0001, 0)
UNIT(Mass, grams, "g", 0.001, 0, 1536,
     "%g|%g|gram", "% g|% g|grams", "% gram|% grams|grams", "%克|克", "%克|克", "%克|克")
UNIT(Mass, kilograms, "kg", 1, 0, 1537,
     "%kg|%kg|kg", "% kg|% kg|kg", "% kilogram|% kilograms|kilograms", "%千克|千克", "%千克|千克", "%千克|千克")
UNIT(Mass, metricTons, "t", 1000, 0, 1543,
     "%t|%t|t", "% t|% t|t", "% metric ton|% metric tons|metric tons", "%t|公吨", "%公吨|公吨", "%公吨|公吨")
UNIT(Mass, micrograms, "µg", 1e-09, 0, 1541,
     "%μg|%μg|μg", "% μg|% μg|μg", "% microgram|% micrograms|micrograms", "%μg|微克", "%微克|微克", "%微克|微克")
UNIT(Mass, milligrams, "mg", 1e-06, 0, 1542,
     "%mg|%mg|mg", "% mg|% mg|mg", "% milligram|% milligrams|milligrams", "%mg|毫克", "%毫克|毫克", "%毫克|毫克")
PLAIN(Mass, nanograms, "ng", 1e-12, 0)
UNIT(Mass, ounces, "oz", 0.0283495, 0, 1538,
     "%oz|%oz|oz", "% oz|% oz|oz", "% ounce|% ounces|ounces", "%oz|盎司", "%盎司|盎司", "%盎司|盎司")
UNIT(Mass, ouncesTroy, "oz t", 0.03110348, 0, 1546,
     "%oz t|%oz t|oz t", "% oz t|% oz t|oz troy", "% troy ounce|% troy ounces|troy ounces", "%oz t|金衡盎司", "%金衡盎司|金衡盎司", "%金衡制盎司|金衡制盎司")
PLAIN(Mass, picograms, "pg", 1e-15, 0)
UNIT(Mass, poundsMass, "lb", 0.453592, 0, 1539,
     "%#|%#|lb", "% lb|% lb|pounds", "% pound|% pounds|pounds", "%#|磅", "%磅|磅", "%磅|磅")
UNIT(Mass, shortTons, "ton", 907.185, 0, 1544,
     "%tn|%tn|ton", "% tn|% tn|tons", "% ton|% tons|tons", "%tn|吨", "%吨|吨", "%吨|吨")
PLAIN(Mass, slugs, "slug", 14.5939, 0)
UNIT(Mass, stones, "st", 6.35029, 0, 1540,
     "%st|%st|stone", "% st|% st|stones", "% stone|% stones|stones", "%st|英石", "%英石|英石", "%英石|英石")
// Power
PLAIN(Power, femtowatts, "fW", 1e-15, 0)
UNIT(Power, gigawatts, "GW", 1000000000, 0, 1797,
     "%GW|%GW|GW", "% GW|% GW|GW", "% gigawatt|% gigawatts|gigawatts", "%GW|GW", "%吉瓦|吉瓦", "%吉瓦|吉瓦")
UNIT(Power, horsepower, "hp", 745.7, 0, 1794,
     "%hp|%hp|hp", "% hp|% hp|hp", "% horsepower|% horsepower|horsepower", "%hp|hp", "%马力|马力", "%马力|马力")
UNIT(Power, kilowatts, "kW", 1000, 0, 1793,
     "%kW|%kW|kW", "% kW|% kW|kW", "% kilowatt|% kilowatts|kilowatts", "%kW|kW", "%千瓦|千瓦", "%千瓦|千瓦")
UNIT(Power, megawatts, "MW", 1000000, 0, 1796,
     "%MW|%MW|MW", "% MW|% MW|MW", "% megawatt|% megawatts|megawatts", "%MW|MW", "%兆瓦|兆瓦", "%兆瓦|兆瓦")
PLAIN(Power, microwatts, "µW", 1e-06, 0)
UNIT(Power, milliwatts, "mW", 0.001, 0, 1795,
     "%mW|%mW|mW", "% mW|% mW|mW", "% milliwatt|% milliwatts|milliwatts", "%mW|mW", "%毫瓦|毫瓦", "%毫瓦|毫瓦")
PLAIN(Power, nanowatts, "nW", 1e-09, 0)
PLAIN(Power, picowatts, "pW", 1e-12, 0)
PLAIN(Power, terawatts, "TW", 1000000000000, 0)
UNIT(Power, watts, "W", 1, 0, 1792,
     "%W|%W|watt", "% W|% W|watts", "% watt|% watts|watts", "%W|W", "%瓦|瓦特", "%瓦特|瓦特")
// Pressure
UNIT(Pressure, bars, "bar", 100000, 0, 2057,
     "%bar|%bar|bar", "% bar|% bar|bar", "% bar|% bars|bars", "%bar|巴", "%巴|巴", "%巴|巴")
PLAIN(Pressure, gigapascals, "GPa", 1000000000, 0)
UNIT(Pressure, hectopascals, "hPa", 100, 0, 2048,
     "%hPa|%hPa|hPa", "% hPa|% hPa|hPa", "% hectopascal|% hectopascals|hectopascals", "%百帕|百帕", "%百帕|百帕", "%百帕斯卡|百帕斯卡")
UNIT(Pressure, inchesOfMercury, "inHg", 3386.39, 0, 2049,
     "%″ Hg|%″ Hg|″ Hg", "% inHg|% inHg|in Hg", "% inch of mercury|% inches of mercury|inches of mercury", "%英寸汞柱|英寸汞柱", "%英寸汞柱|英寸汞柱", "%英寸汞柱|英寸汞柱")
UNIT(Pressure, kilopascals, "kPa", 1000, 0, 2054,
     "%kPa|%kPa|kPa", "% kPa|% kPa|kPa", "% kilopascal|% kilopascals|kilopascals", "%kPa|千帕", "%千帕|千帕", "%千帕斯卡|千帕斯卡")
UNIT(Pressure, megapascals, "MPa", 1000000, 0, 2055,
     "%MPa|%MPa|MPa", "% MPa|% MPa|MPa", "% megapascal|% megapascals|megapascals", "%MPa|兆帕", "%兆帕|兆帕", "%兆帕斯卡|兆帕斯卡")
UNIT(Pressure, millibars, "mbar", 100, 0, 2050,
     "%mb|%mb|mbar", "% mbar|% mbar|mbar", "% millibar|% millibars|millibars", "%毫巴|毫巴", "%毫巴|毫巴", "%毫巴|毫巴")
UNIT(Pressure, millimetersOfMercury, "mmHg", 133.322, 0, 2051,
     "%mmHg|%mmHg|mm Hg", "% mmHg|% mmHg|mm Hg", "% millimeter of mercury|% millimeters of mercury|millimeters of mercury", "%mmHg|毫米汞柱", "%毫米汞柱|毫米汞柱", "%毫米汞柱|毫米汞柱")
PLAIN(Pressure, newtonsPerMetersSquared, "N/m²", 1, 0)
UNIT(Pressure, poundsForcePerSquareInch, "psi", 6894.76, 0, 2052,
     "%psi|%psi|psi", "% psi|% psi|psi", "% pound-force per square inch|% pounds-force per square inch|pounds-force per square inch", "%psi|磅/平方英寸", "每平方英寸%磅|磅/平方英寸", "每平方英寸%磅|磅/平方英寸")
// Speed
UNIT(Speed, kilometersPerHour, "km/h", 0.277778, 0, 2305,
     "%km/h|%km/h|km/hr", "% km/h|% km/h|km/hour", "% kilometer per hour|% kilometers per hour|kilometers per hour", "%公里/时|公里/小时", "%公里/时|公里/小时", "%公里/小时|公里/小时")
UNIT(Speed, knots, "kn", 0.514444, 0, 2307,
     "%kn|%kn|kn", "% kn|% kn|kn", "% knot|% knots|knots", "%节|节", "%节|节", "%节|节")
UNIT(Speed, metersPerSecond, "m/s", 1, 0, 2304,
     "%m/s|%m/s|m/s", "% m/s|% m/s|meters/sec", "% meter per second|% meters per second|meters per second", "%米/秒|米/秒", "%米/秒|米/秒", "每秒%米|米/秒")
UNIT(Speed, milesPerHour, "mph", 0.44704, 0, 2306,
     "%mph|%mph|mi/hr", "% mph|% mph|miles/hour", "% mile per hour|% miles per hour|miles per hour", "%英里/小时|英里/小时", "%英里/小时|英里/小时", "每小时%英里|英里/小时")
// Temperature
UNIT(Temperature, celsius, "°C", 1, 273.15, 2560,
     "%°C|%°C|°C", "%°C|%°C|deg. C", "% degree Celsius|% degrees Celsius|degrees Celsius", "%°C|°C", "%°C|°C", "%摄氏度|摄氏度")
UNIT(Temperature, fahrenheit, "°F", 0.55555555555556, 255.37222222222428, 2561,
     "%°|%°|°F", "%°F|%°F|deg. F", "% degree Fahrenheit|% degrees Fahrenheit|degrees Fahrenheit", "%°F|°F", "%°F|°F", "%华氏度|华氏度")
UNIT(Temperature, kelvin, "K", 1, 0, 2562,
     "%K|%K|K", "% K|% K|K", "% kelvin|% kelvins|kelvins", "%K|K", "%K|K", "%开尔文|开尔文")
// Volume
UNIT(Volume, acreFeet, "af", 1233000, 0, 2829,
     "%ac ft|%ac ft|acre ft", "% ac ft|% ac ft|acre ft", "% acre-foot|% acre-feet|acre-feet", "%ac ft|英亩英尺", "%英亩英尺|英亩英尺", "%英亩英尺|英亩英尺")
UNIT(Volume, bushels, "bsh", 35.2391, 0, 2830,
     "%bu|%bu|bushel", "% bu|% bu|bushels", "% bushel|% bushels|bushels", "%bu|蒲式耳", "%蒲式耳|蒲式耳", "%蒲式耳|蒲式耳")
UNIT(Volume, centiliters, "cL", 0.01, 0, 2820,
     "%cL|%cL|cL", "% cL|% cL|cL", "% centiliter|% centiliters|centiliters", "%cL|cL", "%厘升|厘升", "%厘升|厘升")
UNIT(Volume, cubicCentimeters, "cm³", 0.001, 0, 2824,
     "%cm³|%cm³|cm³", "% cm³|% cm³|cm³", "% cubic centimeter|% cubic centimeters|cubic centimeters", "%cm³|cm³", "%立方厘米|立方厘米", "%立方厘米|立方厘米")
PLAIN(Volume, cubicDecimeters, "dm³", 1, 0)
UNIT(Volume, cubicFeet, "ft³", 28.3168, 0, 2827,
     "%ft³|%ft³|ft³", "% ft³|% ft³|feet³", "% cubic foot|% cubic feet|cubic feet", "%ft³|ft³", "%立方英尺|立方英尺", "%立方英尺|立方英尺")
UNIT(Volume, cubicInches, "in³", 0.0163871, 0, 2826,
     "%in³|%in³|in³", "% in³|% in³|inches³", "% cubic inch|% cubic inches|cubic inches", "%in³|in³", "%立方英寸|立方英寸", "%立方英寸|立方英寸")
UNIT(Volume, cubicKilometers, "km³", 1000000000000, 0, 2817,
     "%km³|%km³|km³", "% km³|% km³|km³", "% cubic kilometer|% cubic kilometers|cubic kilometers", "%km³|km³", "%立方千米|立方千米", "%立方千米|立方千米")
UNIT(Volume, cubicMeters, "m³", 1000, 0, 2825,
     "%m³|%m³|m³", "% m³|% m³|m³", "% cubic meter|% cubic meters|cubic meters", "%m³|m³", "%立方米|立方米", "%立方米|立方米")
UNIT(Volume, cubicMiles, "mi³", 4168000000000, 0, 2818,
     "%mi³|%mi³|mi³", "% mi³|% mi³|mi³", "% cubic mile|% cubic miles|cubic miles", "%mi³|mi³", "%立方英里|立方英里", "%立方英里|立方英里")
PLAIN(Volume, cubicMillimeters, "mm³", 1e-06, 0)
UNIT(Volume, cubicYards, "yd³", 764.555, 0, 2828,
     "%yd³|%yd³|yd³", "% yd³|% yd³|yards³", "% cubic yard|% cubic yards|cubic yards", "%yd³|yd³", "%立方码|立方码", "%立方码|立方码")
UNIT(Volume, cups, "cup", 0.24, 0, 2834,
     "%c|%c|cup", "% c|% c|cups", "% cup|% cups|cups", "%c|杯", "%杯|杯", "%杯|杯")
UNIT(Volume, deciliters, "dL", 0.1, 0, 2821,
     "%dL|%dL|dL", "% dL|% dL|dL", "% deciliter|% deciliters|deciliters", "%dL|dL", "%分升|分升", "%分升|分升")
UNIT(Volume, fluidOunces, "fl oz", 0.0295735, 0, 2833,
     "%fl oz|%fl oz|fl oz", "% fl oz|% fl oz|fl oz", "% fluid ounce|% fluid ounces|fluid ounces", "%fl oz|液盎司", "%液盎司|液盎司", "%液盎司|液盎司")
UNIT(Volume, gallons, "gal", 3.78541, 0, 2837,
     "%gal|%gal|gal", "% gal|% gal|gal", "% gallon|% gallons|gallons", "%gal|gal", "%加仑|加仑", "%加仑|加仑")
UNIT(Volume, imperialFluidOunces, "fl oz", 0.0284131, 0, 2833,
     "%fl oz|%fl oz|fl oz", "% fl oz|% fl oz|fl oz", "% fluid ounce|% fluid ounces|fluid ounces", "%fl oz|液盎司", "%液盎司|液盎司", "%液盎司|液盎司")
UNIT(Volume, imperialGallons, "gal", 4.54609, 0, 2840,
     "%gal-Im|%gal-Im|Imp gal", "% gal Imp.|% gal Imp.|Imp. gal", "% Imp. gallon|% Imp. gallons|Imp. gallons", "%galIm|英制加仑", "%英制加仑|英制加仑", "%英制加仑|英制加仑")
UNIT(Volume, imperialPints, "pt", 0.568261, 0, 2835,
     "%pt|%pt|pt", "% pt|% pt|pints", "% pint|% pints|pints", "%pt|pt", "%品脱|品脱", "%品脱|品脱")
UNIT(Volume, imperialQuarts, "qt", 1.13652, 0, 2836,
     "%qt|%qt|qt", "% qt|% qt|qts", "% quart|% quarts|quarts", "%qt|qt", "%夸脱|夸脱", "%夸脱|夸脱")
UNIT(Volume, imperialTablespoons, "tbsp", 0.0177582, 0, 2832,
     "%tbsp|%tbsp|tbsp", "% tbsp|% tbsp|tbsp", "% tablespoon|% tablespoons|tablespoons", "%tbsp|汤匙", "%汤匙|汤匙", "%汤匙|汤匙")
UNIT(Volume, imperialTeaspoons, "tsp", 0.00591939, 0, 2831,
     "%tsp|%tsp|tsp", "% tsp|% tsp|tsp", "% teaspoon|% teaspoons|teaspoons", "%tsp|tsp", "%茶匙|茶匙", "%茶匙|茶匙")
PLAIN(Volume, kiloliters, "kL", 1000, 0)
UNIT(Volume, liters, "L", 1, 0, 2816,
     "%L|%L|liter", "% L|% L|liters", "% liter|% liters|liters", "%升|升", "%升|升", "%升|升")
UNIT(Volume, megaliters, "ML", 1000000, 0, 2823,
     "%ML|%ML|ML", "% ML|% ML|ML", "% megaliter|% megaliters|megaliters", "%兆升|兆升", "%兆升|兆升", "%兆升|兆升")
UNIT(Volume, metricCups, "metric cup", 0.25, 0, 2838,
     "%mc|%mc|mcup", "% mc|% mc|mcup", "% metric cup|% metric cups|metric cups", "%mc|mcup", "%公制杯|公制杯", "%公制杯|公制杯")
UNIT(Volume, milliliters, "mL", 0.001, 0, 2819,
     "%mL|%mL|mL", "% mL|% mL|mL", "% milliliter|% milliliters|milliliters", "%mL|mL", "%毫升|毫升", "%毫升|毫升")
UNIT(Volume, pints, "pt", 0.473176, 0, 2835,
     "%pt|%pt|pt", "% pt|% pt|pints", "% pint|% pints|pints", "%pt|pt", "%品脱|品脱", "%品脱|品脱")
UNIT(Volume, quarts, "qt", 0.946353, 0, 2836,
     "%qt|%qt|qt", "% qt|% qt|qts", "% quart|% quarts|quarts", "%qt|qt", "%夸脱|夸脱", "%夸脱|夸脱")
UNIT(Volume, tablespoons, "tbsp", 0.0147868, 0, 2832,
     "%tbsp|%tbsp|tbsp", "% tbsp|% tbsp|tbsp", "% tablespoon|% tablespoons|tablespoons", "%tbsp|汤匙", "%汤匙|汤匙", "%汤匙|汤匙")
UNIT(Volume, teaspoons, "tsp", 0.00492892, 0, 2831,
     "%tsp|%tsp|tsp", "% tsp|% tsp|tsp", "% teaspoon|% teaspoons|teaspoons", "%tsp|tsp", "%茶匙|茶匙", "%茶匙|茶匙")
