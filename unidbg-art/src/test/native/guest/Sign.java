import com.android.apksig.ApkSigner;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.List;

/** Sign.java KEYSTORE IN OUT: signs an APK with the only key of a store, whose password is android. */
public class Sign {

    public static void main(String[] args) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        char[] password = "android".toCharArray();
        try (InputStream in = new FileInputStream(args[0])) {
            store.load(in, password);
        }
        String alias = store.aliases().nextElement();
        ApkSigner.SignerConfig signer = new ApkSigner.SignerConfig.Builder(alias, (PrivateKey) store.getKey(alias, password), List.of((X509Certificate) store.getCertificate(alias))).build();
        new ApkSigner.Builder(List.of(signer)).setInputApk(new File(args[1])).setOutputApk(new File(args[2])).setV1SigningEnabled(false).setV2SigningEnabled(true).build().sign();
    }

}
