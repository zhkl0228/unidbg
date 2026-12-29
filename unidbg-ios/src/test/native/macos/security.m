#import <CommonCrypto/CommonCrypto.h>
#import <Foundation/Foundation.h>
#import <Security/Security.h>

static void print(const char *name, const uint8_t *bytes, size_t size) {
    printf("%s ", name);
    for (size_t i = 0; i < size; i++) {
        printf("%02x", bytes[i]);
    }
    printf("\n");
}

/* A key of the file-based keychain, which is the default of macOS, is made by securityd. */
static SecKeyRef createKey(CFStringRef type, int bits) {
    NSDictionary *attributes = @{
        (id) kSecAttrKeyType: (__bridge id) type,
        (id) kSecAttrKeySizeInBits: @(bits),
        (id) kSecUseDataProtectionKeychain: @YES
    };
    CFErrorRef error = NULL;
    SecKeyRef key = SecKeyCreateRandomKey((__bridge CFDictionaryRef) attributes, &error);
    if (key == NULL) {
        printf("%s\n", ((__bridge NSError *) error).description.UTF8String);
        exit(1);
    }
    return key;
}

int main(void) {
    @autoreleasepool {
        uint8_t hash[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256("abc", 3, hash);
        print("sha256", hash, sizeof(hash));
        uint8_t key[16] = {1}, encrypted[32], random[8];
        size_t size;
        CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, key, sizeof(key), NULL, "hello", 5, encrypted, sizeof(encrypted), &size);
        print("aes", encrypted, size);
        printf("random %d\n", SecRandomCopyBytes(kSecRandomDefault, sizeof(random), random));

        CFDataRef message = (__bridge CFDataRef) [@"message" dataUsingEncoding:NSUTF8StringEncoding];
        SecKeyRef curve = createKey(kSecAttrKeyTypeECSECPrimeRandom, 256);
        CFDataRef signature = SecKeyCreateSignature(curve, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, message, NULL);
        printf("signature %d\n", SecKeyVerifySignature(SecKeyCopyPublicKey(curve), kSecKeyAlgorithmECDSASignatureMessageX962SHA256, message, signature, NULL));
        SecKeyRef rsa = createKey(kSecAttrKeyTypeRSA, 2048);
        CFDataRef secret = SecKeyCreateEncryptedData(SecKeyCopyPublicKey(rsa), kSecKeyAlgorithmRSAEncryptionOAEPSHA256, message, NULL);
        CFDataRef plain = SecKeyCreateDecryptedData(rsa, kSecKeyAlgorithmRSAEncryptionOAEPSHA256, secret, NULL);
        printf("rsa %ld %d\n", CFDataGetLength(secret), CFEqual(plain, message));
    }
    return 0;
}
