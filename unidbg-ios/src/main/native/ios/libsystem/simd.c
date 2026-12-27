#include <fenv.h>
#include <arm_neon.h>
#include <math.h>
#include <simd/simd.h>

// What simd/simd.h takes from the library, all of it from iOS 8 and later

const simd_float2x2 matrix_identity_float2x2 = {{{1, 0}, {0, 1}}};
const simd_float3x3 matrix_identity_float3x3 = {{{1, 0, 0}, {0, 1, 0}, {0, 0, 1}}};
const simd_float4x4 matrix_identity_float4x4 = {{{1, 0, 0, 0}, {0, 1, 0, 0}, {0, 0, 1, 0}, {0, 0, 0, 1}}};
const simd_double2x2 matrix_identity_double2x2 = {{{1, 0}, {0, 1}}};
const simd_double3x3 matrix_identity_double3x3 = {{{1, 0, 0}, {0, 1, 0}, {0, 0, 1}}};
const simd_double4x4 matrix_identity_double4x4 = {{{1, 0, 0, 0}, {0, 1, 0, 0}, {0, 0, 1, 0}, {0, 0, 0, 1}}};

// The inverse of a matrix, for simd_inverse(): the transposed cofactors, divided by the determinant

#define INVERSES(prefix, type, vector2, vector3, vector4) \
prefix##2x2 __invert_##type##2(prefix##2x2 m) { \
  vector2 a = m.columns[0], b = m.columns[1]; \
  return simd_mul(1 / simd_determinant(m), simd_matrix((vector2) {b.y, -a.y}, (vector2) {-b.x, a.x})); \
} \
prefix##3x3 __invert_##type##3(prefix##3x3 m) { \
  vector3 a = m.columns[0], b = m.columns[1], c = m.columns[2]; \
  return simd_mul(1 / simd_determinant(m), simd_transpose(simd_matrix(simd_cross(b, c), simd_cross(c, a), simd_cross(a, b)))); \
} \
/* The cross product in four dimensions: a vector at right angles to the other three */ \
static vector4 cross4_##type(vector4 a, vector4 b, vector4 c) { \
  return (vector4) { \
    simd_dot(a.yzw, simd_cross(b.yzw, c.yzw)), -simd_dot(a.xzw, simd_cross(b.xzw, c.xzw)), \
    simd_dot(a.xyw, simd_cross(b.xyw, c.xyw)), -simd_dot(a.xyz, simd_cross(b.xyz, c.xyz)) \
  }; \
} \
prefix##4x4 __invert_##type##4(prefix##4x4 m) { \
  vector4 a = m.columns[0], b = m.columns[1], c = m.columns[2], d = m.columns[3]; \
  prefix##4x4 cofactors = simd_matrix(cross4_##type(b, c, d), -cross4_##type(a, c, d), cross4_##type(a, b, d), -cross4_##type(a, b, c)); \
  return simd_mul(1 / simd_dot(a, cofactors.columns[0]), simd_transpose(cofactors)); \
}

INVERSES(simd_float, f, simd_float2, simd_float3, simd_float4)
INVERSES(simd_double, d, simd_double2, simd_double3, simd_double4)

// The functions of math.h for each element

#define UNARY(name, function) \
simd_float4 _simd_##name##_f4(simd_float4 x) { \
  return (simd_float4) {function##f(x.x), function##f(x.y), function##f(x.z), function##f(x.w)}; \
} \
simd_double2 _simd_##name##_d2(simd_double2 x) { \
  return (simd_double2) {function(x.x), function(x.y)}; \
}

#define BINARY(name) \
simd_float4 _simd_##name##_f4(simd_float4 x, simd_float4 y) { \
  return (simd_float4) {name##f(x.x, y.x), name##f(x.y, y.y), name##f(x.z, y.z), name##f(x.w, y.w)}; \
} \
simd_double2 _simd_##name##_d2(simd_double2 x, simd_double2 y) { \
  return (simd_double2) {name(x.x, y.x), name(x.y, y.y)}; \
}

UNARY(ceil, ceil)
UNARY(floor, floor)
UNARY(rint, rint)
UNARY(trunc, trunc)
UNARY(round, round)
UNARY(sin, sin)
UNARY(cos, cos)
UNARY(tan, tan)
UNARY(asin, asin)
UNARY(acos, acos)
UNARY(atan, atan)
UNARY(sinpi, __sinpi)
UNARY(cospi, __cospi)
UNARY(tanpi, __tanpi)
UNARY(sinh, sinh)
UNARY(cosh, cosh)
UNARY(tanh, tanh)
UNARY(asinh, asinh)
UNARY(acosh, acosh)
UNARY(atanh, atanh)
UNARY(exp, exp)
UNARY(exp2, exp2)
UNARY(exp10, __exp10)
UNARY(expm1, expm1)
UNARY(log, log)
UNARY(log2, log2)
UNARY(log10, log10)
UNARY(log1p, log1p)
UNARY(cbrt, cbrt)
UNARY(erf, erf)
UNARY(erfc, erfc)
UNARY(tgamma, tgamma)
UNARY(lgamma, lgamma)

BINARY(atan2)
BINARY(hypot)
BINARY(pow)
BINARY(fmod)
BINARY(remainder)
BINARY(nextafter)

#define SINE_AND_COSINE(name, sine, cosine, type, suffix) \
void _simd_##name##_##suffix(type x, type *sin, type *cos) { \
  *sin = _simd_##sine##_##suffix(x); \
  *cos = _simd_##cosine##_##suffix(x); \
}

SINE_AND_COSINE(sincos, sin, cos, simd_float4, f4)
SINE_AND_COSINE(sincos, sin, cos, simd_double2, d2)
SINE_AND_COSINE(sincospi, sinpi, cospi, simd_float4, f4)
SINE_AND_COSINE(sincospi, sinpi, cospi, simd_double2, d2)

simd_float4 _simd_fma_f4(simd_float4 x, simd_float4 y, simd_float4 z) {
  return vfmaq_f32(z, x, y);
}

simd_double2 _simd_fma_d2(simd_double2 x, simd_double2 y, simd_double2 z) {
  return vfmaq_f64(z, x, y);
}

const fenv_t _FE_DFL_DISABLE_DENORMS_ENV = {.__fpcr = 0x1000000};
