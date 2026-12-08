#pragma once

// A small decimal number reader. On nRF52 it stands in for the C library's strtod() and strtof() (and
// atof(), which calls strtod()), whose full reader with hex floats, NaN and infinity is about 5 KB.
//
// It reads: white space, an optional sign, digits with at most one '.', and an optional exponent (e or E,
// optional sign, digits). At least one digit is needed; without one, nothing is read (*end = s, 0).
// It doesn't read hex floats, "nan" or "inf" ("inf" gives 0 with nothing read, as for any non-number).
// A number from 1e308 up gives the largest finite double (strtof: from FLT_MAX up, the largest float)
// instead of infinity, so a range check on the result always works; too small gives 0. errno is not set.
//
// The result is exact (the same as a correctly rounding strtod) when the number has at most 15
// significant digits and the decimal point moves it by at most 22 places, which is every number anyone
// types for a frequency, a bandwidth or a setting; past that it can be off in the last bit or so.

double small_strtod(const char* s, char** end);
