/***** BEGIN LICENSE BLOCK *****
 * Version: EPL 1.0/GPL 2.0/LGPL 2.1
 *
 * The contents of this file are subject to the Eclipse Public
 * License Version 1.0 (the "License"); you may not use this file
 * except in compliance with the License. You may obtain a copy of
 * the License at http://www.eclipse.org/legal/epl-v10.html
 *
 * Software distributed under the License is distributed on an "AS
 * IS" basis, WITHOUT WARRANTY OF ANY KIND, either express or
 * implied. See the License for the specific language governing
 * rights and limitations under the License.
 *
 * Copyright (C) 2006, 2007 Ola Bini <ola@ologix.com>
 *
 * Alternatively, the contents of this file may be used under the terms of
 * either of the GNU General Public License Version 2 or later (the "GPL"),
 * or the GNU Lesser General Public License Version 2.1 or later (the "LGPL"),
 * in which case the provisions of the GPL or the LGPL are applicable instead
 * of those above. If you wish to allow use of your version of this file only
 * under the terms of either the GPL or the LGPL, and not to allow others to
 * use your version of this file under the terms of the EPL, indicate your
 * decision by deleting the provisions above and replace them with the notice
 * and other provisions required by the GPL or the LGPL. If you do not delete
 * the provisions above, a recipient may use your version of this file under
 * the terms of any one of the EPL, the GPL or the LGPL.
 ***** END LICENSE BLOCK *****/
package org.jruby.ext.openssl;

import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import javax.crypto.Mac;

import org.jruby.Ruby;
import org.jruby.RubyClass;
import org.jruby.RubyModule;
import org.jruby.RubyObject;
import org.jruby.anno.JRubyMethod;
import org.jruby.exceptions.RaiseException;
import org.jruby.runtime.builtin.IRubyObject;
import org.jruby.util.ByteList;
import org.jruby.runtime.Visibility;
import org.jruby.ext.openssl.log.Logger;

import static org.jruby.ext.openssl.OpenSSL.throwOperationErrorOrOriginal;
import static org.jruby.ext.openssl.util.RubySupport.newError;
import static org.jruby.ext.openssl.util.RubySupport.newString;

/**
 * @author <a href="mailto:ola.bini@ki.se">Ola Bini</a>
 */
public class HMAC extends RubyObject {
    private static final Logger LOG = Logger.getLogger(HMAC.class);
    private static final long serialVersionUID = 7602535792884680307L;

    static void createHMAC(final Ruby runtime, final RubyModule OpenSSL, final RubyClass OpenSSLError) {
        RubyClass HMAC = OpenSSL.defineClassUnder("HMAC", runtime.getObject(), (r, klass) -> new HMAC(r, klass));
        OpenSSL.defineClassUnder("HMACError", OpenSSLError, OpenSSLError.getAllocator());
        HMAC.defineAnnotatedMethods(HMAC.class);
    }

    static RubyClass _HMAC(final Ruby runtime) {
        return (RubyClass) runtime.getModule("OpenSSL").getConstantAt("HMAC");
    }

    static Mac getMacInstance(final String algorithmName) throws NoSuchAlgorithmException {
        final StringBuilder algName = new StringBuilder(5 + algorithmName.length());
        algName.append("HMAC");
        for ( int i = 0; i < algorithmName.length(); i++ ) {
            char c = algorithmName.charAt(i);
            if ( c != '-' ) algName.append(c);
        }
        try {
            return SecurityHelper.getMac(algName.toString());
        } // some algorithms need the - removed; this is ugly, I know.
        catch (NoSuchAlgorithmException e) {
            algName.insert(4, '-'); // "HMAC-" + algorithmSuffix
            return SecurityHelper.getMac(algName.toString());
        }
    }

    @JRubyMethod(name = "digest", meta = true)
    public static IRubyObject digest(IRubyObject self, IRubyObject digest, IRubyObject key, IRubyObject data) {
        final Ruby runtime = self.getRuntime();
        final String algName = getDigestAlgorithmName(digest);
        final byte[] keyBytes = key.asString().getBytes();
        final ByteList bytes = data.asString().getByteList();
        try {
            Mac mac = getMacInstance(algName);
            mac.init( new SimpleSecretKey(mac.getAlgorithm(), keyBytes) );
            mac.update(bytes.getUnsafeBytes(), bytes.getBegin(), bytes.getRealSize());
            return runtime.newString( new ByteList(mac.doFinal(), false) );
        }
        catch (NoSuchAlgorithmException e) {
            throw Digest.newDigestError(runtime, "unsupported digest algorithm: " + algName, e);
        }
        catch (GeneralSecurityException|IllegalArgumentException e) { // org.bouncycastle.crypto.IllegalKeyException
            LOG.debugStack(runtime, "digest", e);
            throw newHMACError(runtime, e.getMessage(), e);
        }
        catch (Throwable ex) {
            return throwOperationErrorOrOriginal(runtime, ex);
        }
    }

    @JRubyMethod(name = "hexdigest", meta = true)
    public static IRubyObject hexdigest(IRubyObject self, IRubyObject digest, IRubyObject key, IRubyObject data) {
        final Ruby runtime = self.getRuntime();
        final String algName = getDigestAlgorithmName(digest);
        final byte[] keyBytes = key.asString().getBytes();
        final ByteList bytes = data.asString().getByteList();
        try {
            final Mac mac = getMacInstance(algName);
            mac.init( new SimpleSecretKey(mac.getAlgorithm(), keyBytes) );
            mac.update(bytes.getUnsafeBytes(), bytes.getBegin(), bytes.getRealSize());
            return runtime.newString( toHEX( mac.doFinal() ) );
        }
        catch (NoSuchAlgorithmException e) {
            throw Digest.newDigestError(runtime, "unsupported digest algorithm: " + algName, e);
        }
        catch (GeneralSecurityException|IllegalArgumentException e) {
            LOG.debugStack(runtime, "hexdigest", e);
            throw newHMACError(runtime, e.getMessage(), e);
        }
        catch (Throwable ex) {
            return throwOperationErrorOrOriginal(runtime, ex);
        }
    }

    public HMAC(Ruby runtime, RubyClass type) {
        super(runtime,type);
    }

    private Mac mac;
    private byte[] key;
    private ByteList data = new ByteList(64);

    @JRubyMethod(visibility = Visibility.PRIVATE)
    public IRubyObject initialize(IRubyObject key, IRubyObject digest) {
        final String algName = getDigestAlgorithmName(digest);
        try {
            this.mac = getMacInstance(algName);
            this.key = key.asString().getBytes();
            mac.init( SimpleSecretKey.copy(mac.getAlgorithm(), this.key) );
        }
        catch (NoSuchAlgorithmException e) {
            throw Digest.newDigestError(getRuntime(), "unsupported digest algorithm: " + algName, e);
        }
        catch (GeneralSecurityException|IllegalArgumentException e) {
            LOG.debugStack(getRuntime(), "initialize", e);
            throw newHMACError(getRuntime(), e.getMessage(), e);
        }
        catch (Throwable ex) {
            return throwOperationErrorOrOriginal(getRuntime(), ex);
        }
        return this;
    }

    @Override
    @JRubyMethod(visibility = Visibility.PRIVATE)
    public IRubyObject initialize_copy(final IRubyObject obj) {
        if ( this == obj ) return this;

        checkFrozen();

        final HMAC that = ((HMAC) obj);
        if ( that.mac == null ) {
            this.mac = null;
            this.key = null;
            this.data = that.data != null ? new ByteList(that.data) : new ByteList(64);
            return this;
        }

        final String algName = that.mac.getAlgorithm();
        try {
            this.mac = SecurityHelper.getMac(algName);
            this.key = that.key;
            mac.init( SimpleSecretKey.copy(algName, key) );
        }
        catch (NoSuchAlgorithmException e) {
            throw Digest.newDigestError(getRuntime(), "unsupported digest algorithm: " + algName, e);
        }
        catch (GeneralSecurityException|IllegalArgumentException e) {
            LOG.debugStack(getRuntime(), "initialize_copy", e);
            throw newHMACError(getRuntime(), e.getMessage(), e);
        }
        catch (Throwable ex) {
            return throwOperationErrorOrOriginal(getRuntime(), ex);
        }

        data = new ByteList(that.data);

        return this;
    }

    @JRubyMethod(name = { "update", "<<" })
    public IRubyObject update(final IRubyObject obj) {
        if ( mac == null ) {
            throw newHMACError(getRuntime(), "EVP_DigestSignUpdate");
        }
        data.append(obj.convertToString().getByteList());
        return this;
    }

    @JRubyMethod
    public IRubyObject reset() {
        if ( mac == null ) {
            throw newHMACError(getRuntime(), "HMAC wasn't initialized");
        }
        data = new ByteList(64);
        return this;
    }

    @JRubyMethod
    public IRubyObject digest() {
        return newString(getRuntime(), getSignatureBytes());
    }

    @JRubyMethod(name = { "hexdigest", "inspect", "to_s" })
    public IRubyObject hexdigest() {
        return getRuntime().newString(toHEX(getSignatureBytes()));
    }

    private byte[] getSignatureBytes() {
        if ( mac == null ) {
            throw newHMACError(getRuntime(), "EVP_DigestSignFinal: initialization error");
        }
        try {
            mac.reset();
            mac.update(data.getUnsafeBytes(), data.getBegin(), data.getRealSize());
            return mac.doFinal();
        } catch (Throwable ex) {
            return throwOperationErrorOrOriginal(getRuntime(), ex);
        }
    }

    static String getDigestAlgorithmName(final IRubyObject digest) {
        if ( digest instanceof Digest ) {
            return ((Digest) digest).getShortAlgorithm();
        }
        return digest.convertToString().toString(); // StringValueCStr in MRI's ossl_evp_md_fetch
    }

    private static final char[] HEX = {
        '0' , '1' , '2' , '3' , '4' , '5' , '6' , '7' ,
        '8' , '9' , 'a' , 'b' , 'c' , 'd' , 'e' , 'f'
    };

    private static ByteList toHEX(final byte[] data) {
        final ByteList out = new ByteList(data.length * 2);
        for ( int i = 0; i < data.length; i++ ) {
            final byte b = data[i];
            out.append( HEX[ (b >> 4) & 0xF ] );
            out.append( HEX[ b & 0xF ] );
        }
        return out;
    }

    @Override
    public Object toJava(Class target) {
        // explicit-target only; NOTE: returns the live impl - shares (mutable) mac state
        if ( target != Object.class && target.isAssignableFrom(Mac.class) && mac != null ) {
            return mac;
        }
        return super.toJava(target);
    }

    static RaiseException newHMACError(Ruby runtime, String message) {
        return newHMACError(runtime, message, null);
    }

    private static RaiseException newHMACError(Ruby runtime, String message, Throwable cause) {
        return newError(runtime, runtime.getModule("OpenSSL").getClass("HMACError"), message, cause);
    }
}
