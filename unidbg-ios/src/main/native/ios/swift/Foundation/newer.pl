# Turns sources of Foundation into those of a module besides it, whose symbols have the names that they have in Foundation.

# Components and IdentifierType are types of Locale.Language and of Locale.LanguageCode, too, where these are meant without a prefix.
my $types = "Collation|Currency|HourCycle|Language|LanguageCode|MeasurementSystem|NumberingSystem|Region|Script|Subdivision|Variant|Weekday";

if (/^\/\/===-/) { # from swift-foundation
    # That a declaration was in Foundation once has to be said of the extension that it is in, with any version up to its own. It has to be
    # available from the first version on, since this library is for the systems that do not have it.
    s/^\@available\([^\n]*\)\n(?=extension)//mg;
    s/^(?=extension)/\@available(iOS 8.0, *) \@_originallyDefinedIn(module: "Foundation", iOS 8.0)\n/mg;
    s/^(\/\/===-+===\/\/\n\n)/$1import Foundation\n/m;
    s/^(?! *\/\/)(.*)$/my $line = $1; $line =~ s!(?<\!struct )(?<\!enum )(?<\![\w.:"])(?=($types)\b)!Locale.!g; $line/gme;
}

# The SDK has these types, too.
s/\bURL\.(?=DirectoryHint\b)/URL.FoundationNewer::/g;
s/\bLocale\.(?=(Components|IdentifierType|$types)\b)/Locale.FoundationNewer::/g;
