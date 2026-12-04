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
 * Copyright (C) 2006 Ola Bini <ola@ologix.com>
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

import java.net.Socket;
import java.security.AlgorithmParameters;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyManagementException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.ECKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collections;
import java.util.Locale;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedKeyManager;
import javax.net.ssl.X509ExtendedTrustManager;

import org.jruby.Ruby;
import org.jruby.RubyArray;
import org.jruby.RubyClass;
import org.jruby.RubyString;
import org.jruby.RubyFixnum;
import org.jruby.RubyHash;
import org.jruby.RubyInteger;
import org.jruby.RubyModule;
import org.jruby.RubyNumeric;
import org.jruby.RubyObject;
import org.jruby.RubySymbol;
import org.jruby.RubyProc;
import org.jruby.anno.JRubyMethod;
import org.jruby.runtime.Arity;
import org.jruby.runtime.CallBlock;
import org.jruby.runtime.ObjectAllocator;
import org.jruby.runtime.ThreadContext;
import org.jruby.runtime.builtin.IRubyObject;
import org.jruby.runtime.Visibility;
import org.jruby.util.ByteList;
import org.jruby.ext.openssl.log.Logger;

import org.jruby.ext.openssl.x509store.Certificate;
import org.jruby.ext.openssl.x509store.Name;
import org.jruby.ext.openssl.x509store.Store;
import org.jruby.ext.openssl.x509store.StoreContext;
import org.jruby.ext.openssl.x509store.X509AuxCertificate;
import org.jruby.ext.openssl.x509store.X509Object;
import org.jruby.ext.openssl.x509store.X509Utils;

import org.jruby.runtime.callsite.FunctionalCachingCallSite;

import static org.jruby.ext.openssl.CipherStrings.SuiteToOSSL;
import static org.jruby.ext.openssl.util.RubySupport.newUTF8String;
import static org.jruby.ext.openssl.SSL.*;
import static org.jruby.ext.openssl.X509Cert._Certificate;
import static org.jruby.ext.openssl.x509store.StoreContext.ossl_ssl_ex_vcb_idx;

/**
 * @author <a href="mailto:ola.bini@ki.se">Ola Bini</a>
 */
public class SSLContext extends RubyObject {

    private static final long serialVersionUID = -6955774230685920773L;
    private static final Logger LOG = Logger.getLogger(SSLContext.class);
    private static final FunctionalCachingCallSite EACH_CALL_SITE = new FunctionalCachingCallSite("each");

    // Mapping table for OpenSSL's SSL_METHOD -> JSSE's SSLContext algorithm.
    private static final HashMap<String, String> SSL_VERSION_OSSL2JSSE;
    // Mapping table for JSEE's enabled protocols for the algorithm.
    private static final Map<String, String[]> ENABLED_PROTOCOLS;
    // Mapping table from CRuby parse_proto_version(VALUE str)
    private static final Map<String, Integer> PROTO_VERSION_MAP;

    private static final Map<String, Integer> JSSE_TO_VERSION;

    static {
        SSL_VERSION_OSSL2JSSE = new LinkedHashMap<>(32, 1);
        ENABLED_PROTOCOLS = new HashMap<>(16, 1);

        SSL_VERSION_OSSL2JSSE.put("TLSv1", "TLSv1");
        SSL_VERSION_OSSL2JSSE.put("TLSv1_server", "TLSv1");
        SSL_VERSION_OSSL2JSSE.put("TLSv1_client", "TLSv1");
        ENABLED_PROTOCOLS.put("TLSv1", new String[] { "TLSv1" });

        SSL_VERSION_OSSL2JSSE.put("SSLv2", "SSLv2");
        SSL_VERSION_OSSL2JSSE.put("SSLv2_server", "SSLv2");
        SSL_VERSION_OSSL2JSSE.put("SSLv2_client", "SSLv2");
        ENABLED_PROTOCOLS.put("SSLv2", new String[] { "SSLv2" });

        SSL_VERSION_OSSL2JSSE.put("SSLv3", "SSLv3");
        SSL_VERSION_OSSL2JSSE.put("SSLv3_server", "SSLv3");
        SSL_VERSION_OSSL2JSSE.put("SSLv3_client", "SSLv3");
        ENABLED_PROTOCOLS.put("SSLv3", new String[] { "SSLv3" });

        SSL_VERSION_OSSL2JSSE.put("SSLv23", "SSL");
        SSL_VERSION_OSSL2JSSE.put("SSLv23_server", "SSL");
        SSL_VERSION_OSSL2JSSE.put("SSLv23_client", "SSL");

        ENABLED_PROTOCOLS.put("SSL", new String[] { "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3" });

        // Historically we were ahead of MRI to support TLS
        // ... thus the non-standard names version names :

        SSL_VERSION_OSSL2JSSE.put("TLS", "TLS");
        ENABLED_PROTOCOLS.put("TLS", new String[] { "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3" });

        SSL_VERSION_OSSL2JSSE.put("TLSv1.1", "TLSv1.1");
        SSL_VERSION_OSSL2JSSE.put("TLSv1_1_server", "TLSv1.1");
        SSL_VERSION_OSSL2JSSE.put("TLSv1_1_client", "TLSv1.1");
        ENABLED_PROTOCOLS.put("TLSv1.1", new String[] { "TLSv1.1" });

        SSL_VERSION_OSSL2JSSE.put("TLSv1_1", "TLSv1.1"); // supported on MRI 2.x
        SSL_VERSION_OSSL2JSSE.put("TLSv1_2", "TLSv1.2"); // supported on MRI 2.x
        ENABLED_PROTOCOLS.put("TLSv1.2", new String[] { "TLSv1.2" });

        SSL_VERSION_OSSL2JSSE.put("TLSv1.2", "TLSv1.2");
        SSL_VERSION_OSSL2JSSE.put("TLSv1_2_server", "TLSv1.2");
        SSL_VERSION_OSSL2JSSE.put("TLSv1_2_client", "TLSv1.2");

        SSL_VERSION_OSSL2JSSE.put("TLSv1.3", "TLSv1.3");
        SSL_VERSION_OSSL2JSSE.put("TLSv1_3_server", "TLSv1.3");
        SSL_VERSION_OSSL2JSSE.put("TLSv1_3_client", "TLSv1.3");
        SSL_VERSION_OSSL2JSSE.put("TLSv1_3", "TLSv1.3");
        ENABLED_PROTOCOLS.put("TLSv1.3", new String[] { "TLSv1.3" });

        PROTO_VERSION_MAP = new HashMap<>(8, 1);
        PROTO_VERSION_MAP.put("SSL2", SSL.SSL2_VERSION);
        PROTO_VERSION_MAP.put("SSL3", SSL.SSL3_VERSION);
        PROTO_VERSION_MAP.put("TLS1", SSL.TLS1_VERSION);
        PROTO_VERSION_MAP.put("TLS1_1", SSL.TLS1_1_VERSION);
        PROTO_VERSION_MAP.put("TLS1_2", SSL.TLS1_2_VERSION);
        PROTO_VERSION_MAP.put("TLS1_3", SSL.TLS1_3_VERSION);

        JSSE_TO_VERSION = new HashMap<>(8, 1);
        JSSE_TO_VERSION.put("SSLv2", SSL.SSL2_VERSION);
        JSSE_TO_VERSION.put("SSLv3", SSL.SSL3_VERSION);
        JSSE_TO_VERSION.put("TLSv1", SSL.TLS1_VERSION);
        JSSE_TO_VERSION.put("TLSv1.1", SSL.TLS1_1_VERSION);
        JSSE_TO_VERSION.put("TLSv1.2", SSL.TLS1_2_VERSION);
        JSSE_TO_VERSION.put("TLSv1.3", SSL.TLS1_3_VERSION);
    }

    private static final String[] EMPTY_STRING_ARRAY = new String[0];

    private static ObjectAllocator SSLCONTEXT_ALLOCATOR = new ObjectAllocator() {
        public IRubyObject allocate(Ruby runtime, RubyClass klass) {
            return new SSLContext(runtime, klass);
        }
    };

    public static void createSSLContext(final Ruby runtime, final RubyModule SSL) { // OpenSSL::SSL
        RubyClass SSLContext = SSL.defineClassUnder("SSLContext", runtime.getObject(), SSLCONTEXT_ALLOCATOR);

        final ThreadContext context = runtime.getCurrentContext();
        SSLContext.addReadWriteAttribute(context, "cert");
        SSLContext.addReadWriteAttribute(context, "key");
        /*
         * A certificate or Array of certificates that will be sent to the client.
         */
        SSLContext.addReadWriteAttribute(context, "client_ca");
        /*
         * The path to a file containing a PEM-format CA certificate
         */
        SSLContext.addReadWriteAttribute(context, "ca_file");
        /*
         * The path to a directory containing CA certificates in PEM format.
         *
         * Files are looked up by subject's X509 name's hash value.
         */
        SSLContext.addReadWriteAttribute(context, "ca_path");
        SSLContext.addReadWriteAttribute(context, "timeout");
        SSLContext.addReadWriteAttribute(context, "verify_mode");
        /*
         * Number of CA certificates to walk when verifying a certificate chain.
         */
        SSLContext.addReadWriteAttribute(context, "verify_depth");
        /*
         * A callback for additional certificate verification.  The callback is
         * invoked for each certificate in the chain.
         *
         * The callback is invoked with two values.  _preverify_ok_ indicates
         * indicates if the verification was passed (+true+) or not (+false+).
         * _store_context_ is an OpenSSL::X509::StoreContext containing the
         * context used for certificate verification.
         *
         * If the callback returns +false+, the chain verification is immediately
         * stopped and a bad_certificate alert is then sent.
         */
        SSLContext.addReadWriteAttribute(context, "verify_callback");
        /*
         * Whether to check the server certificate is valid for the hostname.
         *
         * In order to make this work, verify_mode must be set to VERIFY_PEER and
         * the server hostname must be given by OpenSSL::SSL::SSLSocket#hostname=.
         */
        SSLContext.addReadWriteAttribute(context, "verify_hostname");
        /*
         * An OpenSSL::X509::Store used for certificate verification.
         */
        SSLContext.addReadWriteAttribute(context, "cert_store");
        /*
         * An Array of extra X509 certificates to be added to the certificate
         * chain.
         *
         * The _cert_, _key_, and _extra_chain_cert_ attributes are deprecated.
         * It is recommended to use #add_certificate instead.
         */
        SSLContext.addReadWriteAttribute(context, "extra_chain_cert");
        SSLContext.addReadWriteAttribute(context, "client_cert_cb");
        SSLContext.addReadWriteAttribute(context, "session_id_context");
        SSLContext.addReadWriteAttribute(context, "tmp_dh_callback");
        SSLContext.addReadWriteAttribute(context, "servername_cb");
        SSLContext.addReadWriteAttribute(context, "renegotiation_cb");
        SSLContext.addReadWriteAttribute(context, "alpn_protocols");
        SSLContext.addReadWriteAttribute(context, "alpn_select_cb");
        SSLContext.addReadWriteAttribute(context, "session_new_cb");

        SSLContext.addReadAttribute(context, "session_remove_cb");
        SSLContext.addReadAttribute(context, "session_get_cb");

        SSLContext.defineAlias("ssl_timeout", "timeout");
        SSLContext.defineAlias("ssl_timeout=", "timeout=");

        SSLContext.defineAnnotatedMethods(SSLContext.class);
        // an SSLContext must not be copied
        SSLContext.undefineMethod("dup");
        SSLContext.undefineMethod("clone");

        final Set<String> methodKeys = SSL_VERSION_OSSL2JSSE.keySet();
        final RubyArray methods = runtime.newArray( methodKeys.size() );
        for ( final String method : methodKeys ) {
            if ( method.indexOf('.') == -1 ) {
                // do not "officially" report TLSv1.1 and TLSv1.2
                methods.append( runtime.newSymbol(method) );
            }
        }
        SSLContext.defineConstant("METHODS", methods);
        SSLContext.deprecateConstant(runtime, "METHODS");

        SSLContext.setConstant("SESSION_CACHE_OFF", runtime.newFixnum(SESSION_CACHE_OFF));
        SSLContext.setConstant("SESSION_CACHE_CLIENT", runtime.newFixnum(SESSION_CACHE_CLIENT));
        SSLContext.setConstant("SESSION_CACHE_SERVER", runtime.newFixnum(SESSION_CACHE_SERVER));
        SSLContext.setConstant("SESSION_CACHE_BOTH", runtime.newFixnum(SESSION_CACHE_BOTH));
        SSLContext.setConstant("SESSION_CACHE_NO_AUTO_CLEAR", runtime.newFixnum(SESSION_CACHE_NO_AUTO_CLEAR));
        SSLContext.setConstant("SESSION_CACHE_NO_INTERNAL_LOOKUP", runtime.newFixnum(SESSION_CACHE_NO_INTERNAL_LOOKUP));
        SSLContext.setConstant("SESSION_CACHE_NO_INTERNAL_STORE", runtime.newFixnum(SESSION_CACHE_NO_INTERNAL_STORE));
        SSLContext.setConstant("SESSION_CACHE_NO_INTERNAL", runtime.newFixnum(SESSION_CACHE_NO_INTERNAL));
    }

    static final int SESSION_CACHE_OFF = 0;
    static final int SESSION_CACHE_CLIENT = 1;
    static final int SESSION_CACHE_SERVER = 2;
    static final int SESSION_CACHE_BOTH = 3; // 1 | 2

    static final int SESSION_CACHE_NO_AUTO_CLEAR = 128;
    static final int SESSION_CACHE_NO_INTERNAL_LOOKUP = 256;
    static final int SESSION_CACHE_NO_INTERNAL_STORE = 512;
    static final int SESSION_CACHE_NO_INTERNAL = 768;

    public SSLContext(Ruby runtime, RubyClass type) {
        super(runtime,type);
    }

    SSLContext(Ruby runtime) {
        super(runtime, _SSLContext(runtime));
    }

    private long options = OP_ALL;

    //private transient CipherStrings.Def cipher_list;
    /* same as above but sorted for lookup */
    //private transient CipherStrings.Def cipher_list_by_id;
    /* TLSv1.3 specific ciphersuites */
    //private transient CipherStrings.Def tls13_ciphersuites;

    private String ciphers = CipherStrings.SSL_DEFAULT_CIPHER_LIST;
    private String protocol = "SSL"; // ctx->method
    private boolean protocolForServer = true;
    private boolean protocolForClient = true;
    private int minProtocolVersion = 0;
    private int maxProtocolVersion = 0;
    private PKey t_key;
    private X509Cert t_cert;

    private int verifyResult = X509Utils.V_OK; // C OpenSSL initializes to X509_V_OK

    // 20480 (SSL_SESSION_CACHE_MAX_SIZE_DEFAULT) in OpenSSL
    private int sessionCacheSize = 0; // leaving this to provider/engine defaults

    // session cache stats counters
    transient volatile int sessionConnectCount;
    transient volatile int sessionConnectGoodCount;
    transient volatile int sessionAcceptCount;
    transient volatile int sessionAcceptGoodCount;
    transient volatile int sessionCacheNum;

    private volatile InternalContext internalContext;
    private final ArrayList<Credential> addedCredentials = new ArrayList<>(); // @certs_and_keys in MRI

    @JRubyMethod(required = 0, optional = 1, visibility = Visibility.PRIVATE)
    public IRubyObject initialize(IRubyObject[] args) {
        assert this.options == OP_ALL; // self.options |= OpenSSL::SSL::OP_ALL
        if ( args.length > 0 ) set_ssl_version(args[0]); // self.ssl_version = version if version
        return initializeImpl();
    }

    final SSLContext initializeImpl() { return this; }

    @JRubyMethod
    public IRubyObject setup(final ThreadContext context) {
        if (isFrozen()) return context.nil;
        return doSetup(context);
    }

    // NOTE: should be usable when context.setup isn't called, user code could:
    // - context.set_params
    // - context.freeze
    // - SSLSocket.new(..., context)
    synchronized IRubyObject doSetup(final ThreadContext context) {
        final Ruby runtime = context.runtime;
 
        if (internalContext != null) return runtime.getFalse();

        final X509Store certStore = getCertStore();

        IRubyObject value;

        value = getInstanceVariable("@key");
        final PKey key;
        if ( value != null && ! value.isNil() ) {
            if ( ! ( value instanceof PKey ) ) {
                throw runtime.newTypeError("OpenSSL::PKey::PKey expected but got @key = " + value.inspect());
            }
            key = (PKey) value;
        } else {
            key = getCallbackKey(context);
        }

        value = getInstanceVariable("@cert");
        final X509Cert cert;
        if ( value != null && ! value.isNil() ) {
            if ( ! ( value instanceof X509Cert ) ) {
                throw runtime.newTypeError("OpenSSL::X509::Certificate expected but got @cert = " + value.inspect());
            }
            cert = (X509Cert) value;
        } else {
            cert = getCallbackCert(context);
        }

        value = getInstanceVariable("@client_ca");
        final List<X509AuxCertificate> clientCA;
        if ( value != null && ! value.isNil() ) {
            if ( value.respondsTo("each") ) {
                clientCA = convertToAuxCerts(context, value);
            } else {
                if ( ! ( value instanceof X509Cert ) ) {
                    throw runtime.newTypeError("OpenSSL::X509::Certificate expected but got @client_ca = " + value.inspect());
                }
                clientCA = Collections.singletonList( ((X509Cert) value).getAuxCert() );
            }
        }
        else clientCA = Collections.emptyList();

        value = getInstanceVariable("@extra_chain_cert");
        final List<X509AuxCertificate> extraChainCert;
        if ( value != null && ! value.isNil() ) {
            extraChainCert = convertToAuxCerts(context, value);
        }
        else {
            extraChainCert = null;
        }

        value = getInstanceVariable("@verify_mode");
        final int verifyMode;
        if ( value != null && ! value.isNil() ) {
            verifyMode = RubyNumeric.fix2int(value);
        }
        else {
            verifyMode = SSL.VERIFY_NONE; // 0x00
        }

        value = getInstanceVariable("@timeout");
        final int timeout;
        if ( value != null && ! value.isNil() ) {
            timeout = RubyNumeric.fix2int(value);
        }
        else {
            timeout = 7200; // OpenSSL default (2h)
        }

        final Store store = certStore != null ? certStore.getStore() : new Store();
        // a raw store (ca_file/ca_path path) needs the verify callback fn so verify_callback is honored
        if (certStore == null) store.setVerifyCallbackFunction(X509Store.verifyCallback);

        final String caFile = getCaFile();
        final String caPath = getCaPath();
        if (caFile != null || caPath != null) {
            try {
                if (store.loadLocations(runtime, caFile, caPath) == 0) {
                    LOG.warn(runtime, "doSetup can't set verify locations");
                }
            }
            catch (Exception e) {
                LOG.debugStack(runtime, "doSetup", e);
                throw newSSLError(runtime, e);
            }
        }

        value = getInstanceVariable("@verify_callback");
        final IRubyObject verifyCallback = ( value != null && ! value.isNil() ) ? value : null;

        value = getInstanceVariable("@verify_depth");
        final int verifyDepth = ( value != null && ! value.isNil() ) ? RubyNumeric.fix2int(value) : -1;

        value = getInstanceVariable("@servername_cb");
        if ( value != null && ! value.isNil() ) {
            // SSL_CTX_set_tlsext_servername_callback(ctx, ssl_servername_cb);
        }

        final String[] alpnProtocols;

        value = getInstanceVariable("@alpn_protocols");
        if ( value != null && ! value.isNil() ) {
            final RubyArray alpnProtocolsAry = value.convertToArray();
            final String[] protocols = new String[alpnProtocolsAry.size()];
            for(int i = 0; i < protocols.length; i++) {
                protocols[i] = alpnProtocolsAry.eltInternal(i).convertToString().asJavaString();
            }
            alpnProtocols = protocols;
        } else {
            alpnProtocols = null;
        }

        final RubyProc alpnSelectCb;
        value = getInstanceVariable("@alpn_select_cb");
        if ( value != null && ! value.isNil() ) {
            alpnSelectCb = (RubyProc) value;
        } else {
            alpnSelectCb = null;
        }


        // NOTE: no API under javax.net to support session get/remove callbacks
        /*
        val = ossl_sslctx_get_sess_id_ctx(self);
        if (!NIL_P(val)){
            StringValue(val);
            if (!SSL_CTX_set_session_id_context(ctx, (unsigned char *)RSTRING_PTR(val),
                                                RSTRING_LEN(val))){
                ossl_raise(eSSLError, "SSL_CTX_set_session_id_context:");
            }
        }

        if (RTEST(rb_iv_get(self, "@session_get_cb"))) {
            SSL_CTX_sess_set_get_cb(ctx, ossl_sslctx_session_get_cb);
            OSSL_Debug("SSL SESSION get callback added");
        }
        if (RTEST(rb_iv_get(self, "@session_new_cb"))) {
            SSL_CTX_sess_set_new_cb(ctx, ossl_sslctx_session_new_cb);
            OSSL_Debug("SSL SESSION new callback added");
        }
        if (RTEST(rb_iv_get(self, "@session_remove_cb"))) {
            SSL_CTX_sess_set_remove_cb(ctx, ossl_sslctx_session_remove_cb);
            OSSL_Debug("SSL SESSION remove callback added");
        }
        */

        internalContext = initSSLContext(context,
                store, clientCA,
                verifyMode, verifyCallback, verifyDepth,
                timeout, alpnProtocols, alpnSelectCb,
                buildCredentials(cert, key, extraChainCert)
        );

        this.freeze(context);

        return runtime.getTrue();
    }

    @JRubyMethod(name = "add_certificate", required = 2, optional = 1)
    public IRubyObject add_certificate(final ThreadContext context, final IRubyObject[] args) {
        final Ruby runtime = context.runtime;
        checkFrozen();

        if ( ! ( args[0] instanceof X509Cert ) ) {
            throw runtime.newTypeError("OpenSSL::X509::Certificate expected but got cert = " + args[0].inspect());
        }
        if ( ! ( args[1] instanceof PKey ) ) {
            throw runtime.newTypeError("OpenSSL::PKey::PKey expected but got pkey = " + args[1].inspect());
        }

        final X509Cert cert = (X509Cert) args[0];
        final PKey key = (PKey) args[1];

        // c: ossl_sslctx_add_certificate - SSL_CTX_use_certificate verifies the key matches
        final X509AuxCertificate auxCert = cert.getAuxCert();
        final PublicKey certPublicKey = auxCert == null ? null : auxCert.getPublicKey();
        final PublicKey keyPublicKey = key.getPublicKey();
        if ( certPublicKey == null ) throw runtime.newArgumentError("certificate does not contain public key");
        final PrivateKey privateKey = key.getPrivateKey();
        if ( privateKey == null ) throw runtime.newArgumentError("private key is needed");
        if ( keyPublicKey == null || ! Arrays.equals(certPublicKey.getEncoded(), keyPublicKey.getEncoded()) ) {
            throw runtime.newArgumentError("public key mismatch");
        }

        final List<X509AuxCertificate> extraChain;
        if ( args.length == 3 && ! args[2].isNil() ) {
            if ( ! ( args[2] instanceof RubyArray ) ) {
                throw runtime.newTypeError("Array expected but got extra_certs = " + args[2].inspect());
            }
            extraChain = convertToAuxCerts(context, args[2]);
        }
        else {
            extraChain = null;
        }

        final String alias = Integer.toString(addedCredentials.size());
        addedCredentials.add(new Credential(alias, auxCert, privateKey, key.getKeyType(), extraChain));

        return this;
    }

    private static class Credential {
        final String alias;
        final X509AuxCertificate leaf;
        final PrivateKey privateKey;
        final String keyType;
        final List<X509AuxCertificate> chain; // null => build from the cert store

        Credential(final String alias,
                   final X509AuxCertificate leaf,
                   final PrivateKey privateKey,
                   final String keyType,
                   final List<X509AuxCertificate> chain) {
            this.alias = alias;
            this.leaf = leaf;
            this.privateKey = privateKey;
            this.keyType = keyType;
            this.chain = chain;
        }
    }

    @JRubyMethod
    public RubyArray ciphers(final ThreadContext context) { // SSL_CTX_get_ciphers
        return newSharedArray(matchedCiphersWithCache(context, this.ciphers).cipherList);
    }

    private CipherListCache matchedCiphersWithCache(final ThreadContext context, final String ciphers) {
        final String contextProtocol = getContextProtocol();
        final CipherListCache cache = cipherListCache;
        if ( contextProtocol.equals(cache.protocol) && ciphers.equals(cache.ciphers) ) {
            return cache;
        }

        return cipherListCache = matchedCiphers(context, ciphers, contextProtocol);
    }

    private CipherListCache matchedCiphers(final ThreadContext context, final String ciphers, final String contextProtocol) {
        final Ruby runtime = context.runtime;
        try {
            final String[] supported = getSupportedCipherSuites(contextProtocol);
            final Collection<CipherStrings.Def> cipherDefs =
                    CipherStrings.matchingCiphers(ciphers, supported, false);

            final List<IRubyObject> cipherList = new ArrayList<>(supported.length);
            for (final String suite : supported) {
                if (isTLSv13CipherSuite(suite)) {
                    final CipherStrings.Def def = CipherStrings.suiteToDef(suite);
                    if (def != null) cipherList.add(cipherInfo(context, def).freeze(context));
                }
            }

            int legacyCipherCount = 0;
            for ( CipherStrings.Def def : cipherDefs ) {
                if (isTLSv13CipherSuite(def.name)) continue;
                cipherList.add(cipherInfo(context, def).freeze(context));
                legacyCipherCount++;
            }
            return new CipherListCache(contextProtocol, ciphers,
                    runtime.newArrayNoCopy(cipherList.toArray(new IRubyObject[cipherList.size()])), legacyCipherCount);
        }
        catch (GeneralSecurityException gse) {
            throw newSSLError(runtime, gse.getMessage());
        }
    }

    private static RubyArray newSharedArray(RubyArray array) {
        return (RubyArray) array.dup(); // shares underlying IRubyObject[] values
    }

    @JRubyMethod(name = "ciphers=")
    public IRubyObject set_ciphers(final ThreadContext context, final IRubyObject ciphers) {
        checkFrozen(); // a set-up (frozen) context must not be weakened
        String cipherString;
        if ( ciphers.isNil() ) {
            cipherString = CipherStrings.SSL_DEFAULT_CIPHER_LIST;
        }
        else if ( ciphers instanceof RubyArray ) {
            final RubyArray ciphs = (RubyArray) ciphers;
            StringBuilder cipherStr = new StringBuilder();
            String sep = "";
            for ( int i = 0; i < ciphs.size(); i++ ) {
                Object elem = ciphs.eltInternal(i);
                if (elem instanceof RubyArray) {
                    elem = ((RubyArray) elem).eltInternal(0);
                } else if (elem instanceof RubyString) {
                    // NOTE: JOSSL allows to pass in Java cipher names (in an array)
                    String osslName = SuiteToOSSL.get(((RubyString) elem).asJavaString());
                    if (osslName != null) elem = osslName;
                }
                cipherStr.append(sep).append( elem.toString() );
                sep = ":";
            }
            cipherString = cipherStr.toString();
        }
        else {
            cipherString = ciphers.asString().toString();
        }

        if (cipherString.equals(CipherStrings.SSL_DEFAULT_CIPHER_LIST)) {
            cipherString = CipherStrings.SSL_DEFAULT_CIPHER_LIST; // due caching
        }

        if ( matchedCiphersWithCache(context, cipherString).legacyCipherCount == 0 ) {
            throw newSSLError(context.runtime, "no cipher match");
        }

        this.ciphers = cipherString;
        return ciphers;
    }

    @JRubyMethod(name = "ssl_version=")
    public IRubyObject set_ssl_version(IRubyObject method) {
        checkFrozen();
        final String version;
        if ( method instanceof RubySymbol ) {
            version = method.toString();
        } else {
            version = method.convertToString().toString();
        }
        final String protocol = SSL_VERSION_OSSL2JSSE.get(version);
        if ( protocol == null ) {
            throw getRuntime().newArgumentError("unknown SSL method `"+ version +"'");
        }
        this.protocol = protocol;
        protocolForServer = ! version.endsWith("_client");
        protocolForClient = ! version.endsWith("_server");
        return method;
    }

    @JRubyMethod(name = "set_minmax_proto_version", visibility = Visibility.PRIVATE)
    public IRubyObject set_minmax_proto_version(ThreadContext context, IRubyObject minVersion, IRubyObject maxVersion) {
        checkFrozen();
        minProtocolVersion = parseProtoVersion(minVersion);
        maxProtocolVersion = parseProtoVersion(maxVersion);

        return context.nil;
    }

    private int parseProtoVersion(IRubyObject version) {
        if (version.isNil())
            return 0;
        if (version instanceof RubyFixnum) {
            return RubyFixnum.fix2int(version);
        }

        String string = version.asString().asJavaString();
        Integer sslVersion = PROTO_VERSION_MAP.get(string);

        if (sslVersion == null) {
            throw getRuntime().newArgumentError("unrecognized version \"" + string + "\"");
        }

        return sslVersion;
    }

    final String getProtocol() { return this.protocol; }

    @JRubyMethod(name = "session_cache_mode")
    public IRubyObject session_cache_mode() {
        return getRuntime().newFixnum(-1); // stub impl
    }

    @JRubyMethod(name = "session_cache_mode=")
    public IRubyObject set_session_cache_mode(IRubyObject mode) {
        return getRuntime().getNil(); // stub impl
    }

    @JRubyMethod(name = "session_cache_size")
    public IRubyObject session_cache_size() {
        return getRuntime().newFixnum(sessionCacheSize);
    }

    @JRubyMethod(name = "session_cache_size=")
    public IRubyObject set_session_cache_size(IRubyObject size) {
        this.sessionCacheSize = RubyInteger.fix2int(size);
        return size;
    }

    @JRubyMethod(name = "session_cache_stats")
    public RubyHash session_cache_stats(final ThreadContext context) {
        final Ruby runtime = context.runtime;
        RubyHash stats = RubyHash.newHash(runtime);
        stats.fastASet(runtime.newSymbol("connect"), runtime.newFixnum(sessionConnectCount));
        stats.fastASet(runtime.newSymbol("connect_good"), runtime.newFixnum(sessionConnectGoodCount));
        stats.fastASet(runtime.newSymbol("accept"), runtime.newFixnum(sessionAcceptCount));
        stats.fastASet(runtime.newSymbol("accept_good"), runtime.newFixnum(sessionAcceptGoodCount));
        stats.fastASet(runtime.newSymbol("cache_num"), runtime.newFixnum(sessionCacheNum));
        return stats;
    }

    @JRubyMethod(name = "session_add")
    public IRubyObject session_add(final ThreadContext context, IRubyObject session) {
        return context.nil; // stub impl
    }

    @JRubyMethod(name = "session_remove")
    public IRubyObject session_remove(final ThreadContext context, IRubyObject session) {
        return context.nil; // stub impl
    }

    @JRubyMethod(name = "flush_sessions")
    public IRubyObject flush_sessions(final ThreadContext context, IRubyObject time) {
        return context.nil; // stub impl
    }

    @JRubyMethod(name = "security_level")
    public IRubyObject security_level(ThreadContext context) {
        return context.runtime.newFixnum(0);  // stub impl
    }

    @JRubyMethod(name = "security_level=")
    public IRubyObject set_security_level(ThreadContext context, IRubyObject level) {
        LOG.debug(context.runtime, "security_level= has no effect");
        return context.nil;
    }

    boolean isProtocolForServer() {
        return protocolForServer;
    }

    boolean isProtocolForClient() {
        return protocolForClient;
    }

    int getLastVerifyResult() {
        return verifyResult;
    }

    void setLastVerifyResult(int verifyResult) {
        this.verifyResult = verifyResult;
    }

    private static CipherListCache cipherListCache = new CipherListCache(null, null, null, 0);

    private static class CipherListCache {
        final String protocol;
        final String ciphers;

        final RubyArray cipherList;
        final int legacyCipherCount;

        CipherListCache(String protocol, String ciphers, RubyArray cipherList, int legacyCipherCount) {
            this.protocol = protocol;
            this.ciphers = ciphers;
            this.cipherList = cipherList;
            this.legacyCipherCount = legacyCipherCount;
        }
    }

    void setApplicationProtocolsOrSelector(final SSLEngine engine) {
        setApplicationProtocolSelector(engine);
        setApplicationProtocols(engine);
    }

    private void setApplicationProtocolSelector(final SSLEngine engine) {
        final RubyProc alpn_select_cb = internalContext.alpnSelectCallback;
        if (alpn_select_cb != null) {
            engine.setHandshakeApplicationProtocolSelector((_engine, protocols) -> {
                final Ruby runtime = getRuntime();
                IRubyObject[] rubyProtocols = new IRubyObject[protocols.size()];
                int i = 0; for (String protocol : protocols) {
                    rubyProtocols[i++] = runtime.newString(protocol);
                }

                IRubyObject[] args = new IRubyObject[] { RubyArray.newArray(runtime, rubyProtocols) };
                IRubyObject selected_protocol = alpn_select_cb.call(runtime.getCurrentContext(), args);
                if (selected_protocol != null && !selected_protocol.isNil()) {
                    return ((RubyString) selected_protocol).asJavaString();
                }
                return null; // callback returned nil - none of the advertised names are acceptable
            });
        }
    }

    private void setApplicationProtocols(final SSLEngine engine) {
        final String[] alpn_protocols = internalContext.alpnProtocols;
        if (alpn_protocols != null) {
            SSLParameters params = engine.getSSLParameters();
            params.setApplicationProtocols(alpn_protocols);
            engine.setSSLParameters(params);
        }
    }

    private static String[] getSupportedCipherSuites(final String protocol)
        throws GeneralSecurityException {
        return dummySSLEngine(protocol).getSupportedCipherSuites();
    }

    private static final TrustManager[] NO_TRUST_MANAGERS = new TrustManager[0];

    /**
     * @implNote engine only reports supported cipher suites (never handshakes)
     * passing null would have JSSE build defaults from the JDK factory (SunJSSE)
     * and read the JDK trust store; an empty array keeps both off the table
     */
    private static SSLEngine dummySSLEngine(final String protocol)
        throws GeneralSecurityException {
        javax.net.ssl.SSLContext sslContext = SecurityHelper.getSSLContext(protocol);
        sslContext.init(null, NO_TRUST_MANAGERS, null);
        return sslContext.createSSLEngine();
    }

    final SSLEngine createSSLEngine(String peerHost, int peerPort) {
        final SSLEngine engine;
        // an empty peerHost implies no SNI (RFC 3546) support requested
        if ( peerHost == null || peerHost.length() == 0 ) {
            // no hints for an internal session reuse strategy
            engine = internalContext.sslContext.createSSLEngine();
        }
        // SNI is attempted for valid peerHost hostname on Java >= 7
        // if peerHost is set to an IP address Java does not use SNI
        else {
            engine = internalContext.sslContext.createSSLEngine(peerHost, peerPort);
        }
        final String[] protocols = getEnabledProtocols(engine);
        engine.setEnabledProtocols(protocols);
        engine.setEnabledCipherSuites( getEnabledCipherSuites(engine, protocols) );

        return engine;
    }

    private String[] getEnabledCipherSuites(final SSLEngine engine, final String[] protocols) {
        final String[] supported = engine.getSupportedCipherSuites();
        Collection<CipherStrings.Def> cipherDefs = CipherStrings.matchingCiphers(this.ciphers, supported, true);
        final ArrayList<String> result = new ArrayList<>(cipherDefs.size());
        for ( CipherStrings.Def def : cipherDefs ) result.add( def.getCipherSuite() );
        // ciphers= only controls TLS <= 1.2; a TLS 1.2 whitelist must NOT disable TLS 1.3
        // (a protocol downgrade the app never requested)
        if ( arrayContains(protocols, "TLSv1.3") ) {
            for ( final String suite : supported ) {
                if ( isTLSv13CipherSuite(suite) && !result.contains(suite) ) result.add(suite);
            }
        }
        return result.toArray(new String[result.size()]);
    }

    // TLS 1.3 suite names have no key-exchange component (no "_WITH_"): TLS_AES_*, TLS_CHACHA20_*
    private static boolean isTLSv13CipherSuite(final String suite) {
        return suite.startsWith("TLS_") && ! suite.contains("_WITH_");
    }

    private String[] getEnabledProtocols(final SSLEngine engine) {
        final String[] enabledProtocols = ENABLED_PROTOCOLS.get(protocol);
        if ( enabledProtocols != null ) {
            final long options = getOptions();
            final String[] engineProtocols = engine.getEnabledProtocols();
            final List<String> protocols = new ArrayList<>(enabledProtocols.length);
            for ( final String enabled : enabledProtocols ) {
                int protocolVersion = JSSE_TO_VERSION.get(enabled);
                if (minProtocolVersion != 0 && protocolVersion < minProtocolVersion) continue;
                if (maxProtocolVersion != 0 && protocolVersion > maxProtocolVersion) continue;

                if (((options & OP_NO_SSLv2) != 0) && enabled.equals("SSLv2")) continue;
                if (((options & OP_NO_SSLv3) != 0) && enabled.equals("SSLv3")) continue;
                if (((options & OP_NO_TLSv1) != 0) && enabled.equals("TLSv1")) continue;
                if (((options & OP_NO_TLSv1_1) != 0) && enabled.equals("TLSv1.1")) continue;
                if (((options & OP_NO_TLSv1_2) != 0) && enabled.equals("TLSv1.2")) continue;
                if (((options & OP_NO_TLSv1_3) != 0) && enabled.equals("TLSv1.3")) continue;

                if (arrayContains(engineProtocols, enabled)) protocols.add(enabled);
            }

            return protocols.toArray(EMPTY_STRING_ARRAY);
        }
        return EMPTY_STRING_ARRAY;
    }

    private static boolean arrayContains(final String[] array, final String value) {
        for (final String elem : array) {
            if (elem.equals(value)) return true;
        }
        return false;
    }

    private static final byte[] TLSv1 = { 'T','L','S','v','1' };
    private static final byte[] SSLv2 = { 'S','S','L','v','2' };
    private static final byte[] SSLv3 = { 'S','S','L','v','3' };

    // a cipher 4-tuple [name, version, bits, alg_bits] (MRI: SSL_CIPHER info)
    RubyArray cipherInfo(final ThreadContext context, final CipherStrings.Def def) {
        final Ruby runtime = context.runtime;
        return runtime.newArrayNoCopy(
            newUTF8String(runtime, def.name).freeze(context),
            newUTF8String(runtime, isTLSv13CipherSuite(def.name) ? "TLSv1.3" : sslVersionString(def.algorithms)).freeze(context),
            runtime.newFixnum(def.algStrengthBits),
            runtime.newFixnum(def.algBits)
        );
    }

    RubyArray currentCipherInfo(final ThreadContext context, final String cipherSuite) {
        final CipherStrings.Def def = CipherStrings.suiteToDef(cipherSuite);
        if (def != null) return cipherInfo(context, def);
        return context.runtime.newArray(newUTF8String(context.runtime, cipherSuite));
    }

    private ByteList sslVersionString(long bits) {
        final ByteList str = new ByteList(18);
        boolean first = true;
        if ( ( bits & CipherStrings.SSL_SSLV3 ) != 0 ) {
            if ( ! first ) str.append('/'); first = false;
            str.append( TLSv1 ); str.append('/'); str.append( SSLv3 );
        }
        if ( ( bits & CipherStrings.SSL_SSLV2 ) != 0 ) {
            if ( ! first ) str.append('/'); // first = false;
            str.append( SSLv2 );
        }
        return str;
    }

    private PKey getCallbackKey(final ThreadContext context) {
        if ( t_key != null ) return t_key;
        initFromCallback(context);
        return t_key;
    }

    private X509Cert getCallbackCert(final ThreadContext context) {
        if ( t_cert != null ) return t_cert;
        initFromCallback(context);
        return t_cert;
    }

    private void initFromCallback(final ThreadContext context) {
        final IRubyObject callback = getInstanceVariable("@client_cert_cb");
        if ( callback != null && ! callback.isNil() ) {
            IRubyObject arr = callback.callMethod(context, "call", this);
            if ( ! ( arr instanceof RubyArray ) ) {
                throw context.runtime.newTypeError("expected @client_cert_cb.call to return an Array but got: " + arr.getMetaClass().getName());
            }
            final IRubyObject cert = ((RubyArray) arr).entry(0);
            final IRubyObject key = ((RubyArray) arr).entry(1);
            if ( ! ( cert instanceof X509Cert ) ) {
                throw context.runtime.newTypeError(cert.inspect() + " is not an instance of OpenSSL::X509::Certificate");
            }
            if ( ! ( key instanceof PKey ) ) {
                throw context.runtime.newTypeError(key.inspect() + " is not an instance of OpenSSL::PKey::PKey");
            }
            t_cert = (X509Cert) cert;
            t_key = (PKey) key;
        }
    }

    private X509Store getCertStore() {
        IRubyObject cert_store = getInstanceVariable("@cert_store");
        if ( cert_store instanceof X509Store ) {
            return (X509Store) cert_store;
        }
        return null;
    }

    private String getCaFile() {
        IRubyObject ca_file = getInstanceVariable("@ca_file");
        if ( ca_file != null && ! ca_file.isNil() ) {
            return ca_file.asString().toString();
        }
        return null;
    }

    private String getCaPath() {
        IRubyObject ca_path = getInstanceVariable("@ca_path");
        if ( ca_path != null && ! ca_path.isNil() ) {
            return ca_path.asString().toString();
        }
        return null;
    }

    long getOptions() {
        return options;
    }

    @JRubyMethod
    public RubyInteger options(ThreadContext context) {
        return context.runtime.newFixnum(getOptions());
    }

    @JRubyMethod(name = "options=")
    public IRubyObject options_set(final IRubyObject options) {
        checkFrozen();
        if (options.isNil()) {
            this.options = OP_ALL;
        } else {
            this.options = RubyNumeric.num2long(options);
        }

        return this;
    }

    private static List<X509AuxCertificate> convertToAuxCerts(final ThreadContext context, IRubyObject value) {
        final RubyModule SSLContext = _SSLContext(context.runtime);
        final RubyModule Certificate = _Certificate(context.runtime);
        if ( value instanceof RubyArray ) {
            final RubyArray val = (RubyArray) value;
            final int size = val.size();
            final ArrayList<X509AuxCertificate> result = new ArrayList<X509AuxCertificate>(size);
            for ( int i=0; i<size; i++ ) result.add( assureCertificate(context, Certificate, val.eltInternal(i)).getAuxCert() );
            return result;
        }
        if ( value instanceof List ) {
            final List<X509Cert> val = (List) value;
            final int size = val.size();
            final ArrayList<X509AuxCertificate> result = new ArrayList<X509AuxCertificate>(size);
            for ( int i=0; i<size; i++ ) result.add( assureCertificate(context, Certificate, val.get(i)).getAuxCert() );
            return result;
        }
        // else :
        final ArrayList<X509AuxCertificate> result = new ArrayList<>();
        EACH_CALL_SITE.call(context, value, value,
            CallBlock.newCallClosure(value, SSLContext, Arity.NO_ARGUMENTS, (ctx, args, block) -> {
                result.add( assureCertificate(ctx, Certificate, args[0]).getAuxCert() );
                return ctx.nil;
            }, context)
        );
        return result;
    }

    private static X509Cert assureCertificate(final ThreadContext context, final RubyModule Certificate, final IRubyObject cert) {
        if ( ! ( Certificate.isInstance(cert) ) ) {
            throw context.runtime.newTypeError("wrong argument : " + cert.inspect() + " is not a " + Certificate.getName());
        }
        return (X509Cert) cert;
    }

    static RubyClass _SSLContext(final Ruby runtime) {
        return (RubyClass) _SSL(runtime).getConstantAt("SSLContext");
    }

    private List<Credential> buildCredentials(final X509Cert cert, final PKey key,
                                              final List<X509AuxCertificate> extraChainCert) {
        if ( cert == null || key == null || key.getPrivateKey() == null || cert.getAuxCert() == null ) {
            return addedCredentials;
        }
        final ArrayList<Credential> credentials = new ArrayList<>(addedCredentials.size() + 1);
        credentials.add(new Credential("@cert", cert.getAuxCert(), key.getPrivateKey(), key.getKeyType(), extraChainCert));
        credentials.addAll(addedCredentials);
        return credentials;
    }

    // NOTE: only used under SunJSSE (engine) provider
    private static Credential translateEdDSAKeys(final Ruby runtime, final Credential credential) {
        final PublicKey publicKey = credential.leaf.getPublicKey();
        if (!"EdDSA".equals(credential.keyType) || publicKey == null) return credential;
        if ("EdDSA".equals(publicKey.getAlgorithm()) && "EdDSA".equals(credential.privateKey.getAlgorithm())) {
            return credential;
        }
        try {
            final KeyFactory keyFactory = KeyFactory.getInstance("EdDSA", "SunEC"); // Java 15+
            final PrivateKey privateKey = (PrivateKey) keyFactory.translateKey(credential.privateKey);
            final PublicKey sunPublicKey = (PublicKey) keyFactory.translateKey(publicKey);
            // same certificate bytes, only the public key object differs
            final X509AuxCertificate leaf = new X509AuxCertificate(credential.leaf) {
                @Override
                public PublicKey getPublicKey() { return sunPublicKey; }
            };
            return new Credential(credential.alias, leaf, privateKey, credential.keyType, credential.chain);
        }
        catch (GeneralSecurityException e) {
            LOG.warn(runtime, "SunJSSE can not use " + publicKey.getAlgorithm() + " credential: ", e);
            return credential;
        }
    }

    private String getContextProtocol() {
        final InternalContext context = internalContext;
        if (context != null) return context.sslContext.getProtocol();
        final IRubyObject cert = getInstanceVariable("@cert");
        final IRubyObject key = getInstanceVariable("@key");
        return getContextProtocol(buildCredentials(
            cert instanceof X509Cert ? (X509Cert) cert : t_cert,
            key instanceof PKey ? (PKey) key : t_key, null));
    }

    private String getContextProtocol(final List<Credential> credentials) {
        if ("SSL".equals(protocol)) {
            for (Credential credential : credentials) {
                if (PKeyMLDSA.isMLDSAAlgorithm(credential.keyType)) {
                    // BCJSSE provides ML-DSA credentials through its TLS context.
                    return "TLS";
                }
            }
        }
        return protocol;
    }

    private InternalContext initSSLContext(ThreadContext context,
        final Store store, final List<X509AuxCertificate> clientCA,
        final int verifyMode, final IRubyObject verifyCallback, final int verifyDepth, final int timeout,
        final String[] alpnProtocols, final RubyProc alpnSelectCb, final List<Credential> certsAndKeys) {

        final InternalContext internalContext;
        try {
            internalContext = new InternalContext(
                    store, clientCA,
                    verifyMode, verifyCallback, verifyDepth,
                    timeout, alpnProtocols, alpnSelectCb,
                    certsAndKeys
            );
            internalContext.initSSLContext(context);
        }
        catch (GeneralSecurityException | IllegalStateException e) {
            // IllegalStateException from BC random initialization: "RDSEED persistently failed to produce entropy"
            throw newSSLError(context.runtime, e);
        }
        return internalContext;
    }

    /**
     * c: SSL_CTX
     */
    private class InternalContext {

        InternalContext(
            final Store store,
            final List<X509AuxCertificate> clientCA,
            final int verifyMode,
            final IRubyObject verifyCallback,
            final int verifyDepth,
            final int timeout,
            final String[] alpnProtocols,
            final RubyProc alpnSelectCallback,
            final List<Credential> certsAndKeys) throws NoSuchAlgorithmException {

            this.store = store;
            this.clientCA = clientCA;
            this.verifyMode = verifyMode;
            this.verifyCallback = verifyCallback;
            this.verifyDepth = verifyDepth;
            this.timeout = timeout;
            this.alpnProtocols = alpnProtocols;
            this.alpnSelectCallback = alpnSelectCallback;

            this.sslContext = SecurityHelper.getSSLContext(getContextProtocol(certsAndKeys));
            this.credentials = convertCredentialsIfNeeded(certsAndKeys);
        }

        private List<Credential> convertCredentialsIfNeeded(final List<Credential> certsAndKeys) {
            if (!"SunJSSE".equals(sslContext.getProvider().getName())) return certsAndKeys;

            final Ruby runtime = getRuntime();
            // SunJSSE skips EdDSA credentials unless both keys report "EdDSA" (BC keys report Ed25519/Ed448)
            List<Credential> credentials = certsAndKeys;
            for (int i = 0; i < certsAndKeys.size(); i++) {
                final Credential credential = certsAndKeys.get(i);
                final Credential translated = translateEdDSAKeys(runtime, credential);
                if (translated != credential) {
                    if (certsAndKeys == credentials) credentials = new ArrayList<>(certsAndKeys);
                    credentials.set(i, translated);
                }
            }
            return credentials;
        }

        void initSSLContext(final ThreadContext context) throws NoSuchAlgorithmException, KeyManagementException {
            final KeyManager[] keyManager = new KeyManager[] { new KeyManagerImpl(this) };
            final TrustManager[] trustManager = new TrustManager[] { new TrustManagerImpl(this) };
            // SSLContext (internals) on Sun JDK :
            // private final java.security.Provider provider; "SunJSSE"
            // private final javax.net.ssl.SSLContextSpi; sun.security.ssl.SSLContextImpl
            sslContext.init(keyManager, trustManager, OpenSSL.getSecureRandom(context));
            // if secureRandom == null JSSE will try :
            // - new SecureRandom();
            // - SecureRandom.getInstance("PKCS11", cryptoProvider);

            if ( protocolForClient ) {
                final SSLSessionContext clientContext = sslContext.getClientSessionContext();
                clientContext.setSessionTimeout(timeout);
                if ( sessionCacheSize >= 0 ) {
                    clientContext.setSessionCacheSize(sessionCacheSize);
                }
            }
            if ( protocolForServer ) {
                final SSLSessionContext serverContext = sslContext.getServerSessionContext();
                serverContext.setSessionTimeout(timeout);
                if ( sessionCacheSize >= 0 ) {
                    serverContext.setSessionCacheSize(sessionCacheSize);
                }
            }
        }

        final Store store;

        final int verifyMode;
        final IRubyObject verifyCallback; // null when unset
        final int verifyDepth; // -1 when unset

        // one or more server/client credentials; empty when no cert/key configured
        final List<Credential> credentials;

        // @client_ca - CAs whose names go into the CertificateRequest message
        final List<X509AuxCertificate> clientCA; // assumed always != null

        private final int timeout;

        private final String[] alpnProtocols;
        private final RubyProc alpnSelectCallback;

        private final javax.net.ssl.SSLContext sslContext;

        // part of ssl_verify_cert_chain
        StoreContext createStoreContext(final String purpose) {
            if ( store == null ) return null;

            final StoreContext storeContext = new StoreContext(store);
            if ( storeContext.init(null, null) == 0 ) return null;

            // for verify_cb: prefer this context's callback; else fall back to the store's own
            storeContext.setExtraData(ossl_ssl_ex_vcb_idx,
                verifyCallback != null ? verifyCallback : store.getExtraData(ossl_ssl_ex_vcb_idx));
            if ( purpose != null ) storeContext.setDefault(purpose);
            storeContext.getParam().inherit(store.getParam());
            if ( verifyDepth >= 0 ) storeContext.setDepth(verifyDepth);
            return storeContext;
        }

        void setLastVerifyResult(int lastVerifyResult) {
            SSLContext.this.setLastVerifyResult(lastVerifyResult);
        }

    }

    private static class KeyManagerImpl extends X509ExtendedKeyManager {

        final InternalContext internalContext;

        KeyManagerImpl(InternalContext internalContext) {
            super();
            this.internalContext = internalContext;
        }

        @Override
        public String chooseEngineClientAlias(String[] keyType, java.security.Principal[] issuers, javax.net.ssl.SSLEngine engine) {
            for (int i = 0; i < keyType.length; i++) {
                String alias = chooseAlias(keyType[i]);
                if (alias != null) return alias;
            }
            return null;
        }

        @Override
        public String chooseEngineServerAlias(String keyType, java.security.Principal[] issuers, javax.net.ssl.SSLEngine engine) {
            return chooseAlias(keyType);
        }

        @Override
        public String chooseClientAlias(String[] keyType, java.security.Principal[] issuers, java.net.Socket socket) {
            for (int i = 0; i < keyType.length; i++) {
                String alias = chooseAlias(keyType[i]);
                if (alias != null) return alias;
            }
            return null;
        }

        @Override
        public String chooseServerAlias(String keyType, java.security.Principal[] issuers, java.net.Socket socket) {
            return chooseAlias(keyType);
        }

        // BCJSSE asks for cipher key types in TLS 1.2 and named curves in TLS 1.3
        private String chooseAlias(final String keyType) {
            if (keyType == null) return null;
            for (int i = 0; i < internalContext.credentials.size(); i++) {
                final Credential credential = internalContext.credentials.get(i);
                if (credential.privateKey != null && keyTypeMatches(keyType, credential)) {
                    return credential.alias; // pick the first credential that matches
                }
            }
            return null;
        }

        private static boolean keyTypeMatches(final String requested, final Credential credential) {
            // BCJSSE may ask for cipher or signature names where SunJSSE asks for key algorithms
            if (requested.equalsIgnoreCase(credential.keyType)) return true;

            switch (requested.toUpperCase(Locale.ROOT)) {
                case "ECDHE_ECDSA":
                    return "EC".equalsIgnoreCase(credential.keyType);
                case "ECDHE_RSA": case "DHE_RSA":
                    return "RSA".equalsIgnoreCase(credential.keyType);
                case "DHE_DSS":
                    return "DSA".equalsIgnoreCase(credential.keyType);
                case "ED25519": case "ED448": // EdDSA alone cannot distinguish Ed25519 from Ed448
                    if (!"EdDSA".equalsIgnoreCase(credential.keyType)) return false;
                    final PublicKey publicKey = credential.leaf.getPublicKey();
                    return (publicKey != null && requested.equalsIgnoreCase(publicKey.getAlgorithm())) ||
                        requested.equalsIgnoreCase(credential.privateKey.getAlgorithm());
                default:
                    if (!"EC".equalsIgnoreCase(credential.keyType) ||
                            !requested.regionMatches(true, 0, "EC/", 0, 3)) return false;
                    return matchesCurve(credential.leaf.getPublicKey(), requested.substring(3));
            }
        }

        private static boolean matchesCurve(final PublicKey publicKey, final String namedGroup) {
            if (!(publicKey instanceof ECKey)) return false;

            try {
                final AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
                parameters.init(new ECGenParameterSpec(namedGroup));
                final ECParameterSpec expected = parameters.getParameterSpec(ECParameterSpec.class);
                final ECParameterSpec actual = ((ECKey) publicKey).getParams();
                // BCJSSE names the TLS 1.3 group; EC alone could select a certificate on another curve
                return actual != null && expected.getCurve().equals(actual.getCurve()) &&
                    expected.getGenerator().equals(actual.getGenerator()) &&
                    expected.getOrder().equals(actual.getOrder()) &&
                    expected.getCofactor() == actual.getCofactor();
            }
            catch (GeneralSecurityException | IllegalArgumentException e) {
                return false;
            }
        }

        private Credential credentialByAlias(String alias) {
            if (alias == null) return null;
            for (int i = 0; i < internalContext.credentials.size(); i++) {
                final Credential credential = internalContext.credentials.get(i);
                if (credential.alias.equals(alias)) return credential;
            }
            return null;
        }

        @Override // c: ssl3_output_cert_chain
        public java.security.cert.X509Certificate[] getCertificateChain(String alias) {
            final Credential credential = credentialByAlias(alias);
            if ( credential == null || credential.leaf == null ) return new java.security.cert.X509Certificate[0];

            if ( credential.chain != null ) {
                // OpenSSL (ssl_add_cert_chain) sends the leaf cert first, then iterates extra_certs
                // getCertificateChain must return the full chain starting with the leaf
                final java.security.cert.X509Certificate[] chain;
                chain = new java.security.cert.X509Certificate[credential.chain.size() + 1];
                chain[0] = credential.leaf;
                for (int i = 0; i < credential.chain.size(); i++) chain[i + 1] = credential.chain.get(i);
                return chain;
            }

            final ArrayList<java.security.cert.X509Certificate> chain = new ArrayList<>(8);
            chain.add(credential.leaf);
            final StoreContext storeCtx = internalContext.createStoreContext(null);
            if (storeCtx != null) {
                X509AuxCertificate x = credential.leaf;
                final int maxChain = Math.max(storeCtx.getParam().getDepth(), 0) + 2;
                while (chain.size() < maxChain && !x.getIssuerDN().equals(x.getSubjectDN())) {
                    try {
                        final Name name = new Name(x.getIssuerX500Principal());
                        X509Object[] s_obj = new X509Object[1];
                        if (storeCtx.getBySubject(X509Utils.X509_LU_X509, name, s_obj) <= 0) {
                            break;
                        }
                        x = ((Certificate) s_obj[0]).cert;
                    }
                    catch (RuntimeException e) {
                        LOG.debugStack(e);
                        break;
                    }
                    catch (Exception e) {
                        LOG.debug("KeyManagerImpl bySubject failed", e);
                        break;
                    }
                    if (chain.contains(x)) break; // avoid circular chains
                    chain.add(x);
                }
            }
            return chain.toArray( new java.security.cert.X509Certificate[chain.size()] );
        }

        @Override
        public String[] getClientAliases(String keyType, java.security.Principal[] issuers) {
            return null;
        }

        @Override
        public java.security.PrivateKey getPrivateKey(String alias) {
            final Credential credential = credentialByAlias(alias);
            return credential == null ? null : credential.privateKey;
        }

        @Override
        public String[] getServerAliases(String keyType, java.security.Principal[] issuers) {
            return null;
        }

    }

    // *extended* trust manager - BCJSSE (unlike SunJSSE) does not invoke a plain X509TrustManager
    private static class TrustManagerImpl extends X509ExtendedTrustManager {

        final InternalContext internalContext;

        TrustManagerImpl(InternalContext internalContext) {
            super();
            this.internalContext = internalContext;
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            verifyCertChain("ssl_client", chain);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            verifyCertChain("ssl_server", chain);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
            verifyCertChain("ssl_client", chain);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
            verifyCertChain("ssl_server", chain);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
            verifyCertChain("ssl_client", chain);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
            verifyCertChain("ssl_server", chain);
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            final int size = internalContext.clientCA.size();
            return internalContext.clientCA.toArray(new X509Certificate[size]);
        }

        // c: ssl_verify_cert_chain
        // OpenSSL always runs verification to populate verify_result (accessible via SSL_get_verify_result) and
        // only aborts handshake when VERIFY_PEER is set; VERIFY_NONE still records the error (for after connect)
        private void verifyCertChain(final String purpose, final X509Certificate[] chain) throws CertificateException {
            final int verifyMode = internalContext.verifyMode;
            final boolean verifyPeer = (verifyMode & SSL.VERIFY_PEER) != 0;
            if ( chain != null && chain.length > 0 ) {
                final StoreContext storeContext = internalContext.createStoreContext(purpose);
                if ( storeContext == null ) {
                    if ( verifyPeer ) throw new CertificateException("couldn't initialize store");
                    return;
                }
                storeContext.setCertificate(chain[0]);
                storeContext.setChain(chain);
                verifyCertChain(storeContext, verifyPeer);
            } else {
                if ( "ssl_client".equals(purpose) && verifyPeer
                        && (verifyMode & SSL.VERIFY_FAIL_IF_NO_PEER_CERT) != 0 ) {
                    throw new CertificateException("no peer certificate"); // fail if no peer cert
                }
            }
        }

        private void verifyCertChain(final StoreContext storeContext, final boolean raiseOnFailure) throws CertificateException {
            final int ok;
            try {
                ok = storeContext.verifyCertificate();
            }
            catch (Exception e) {
                int error = storeContext.getError();
                if ( error == X509Utils.V_OK ) error = X509Utils.V_ERR_CERT_REJECTED;
                internalContext.setLastVerifyResult(error);
                if ( raiseOnFailure ) {
                    throw new VerifyCertificateException(error, e);
                }
                LOG.debugStack("verifyCertChain (failure retained in verify_result)", e);
                return;
            }

            internalContext.setLastVerifyResult(storeContext.getError());
            if ( ok == 0 && raiseOnFailure ) {
                throw new VerifyCertificateException(storeContext.getError(), null);
            }
        }
    }

    // trust manager rejection carrying (per handshake) verify error
    static final class VerifyCertificateException extends CertificateException {
        final int verifyError;

        VerifyCertificateException(final int verifyError, final Throwable cause) {
            super(verifyErrorMessage(verifyError), cause);
            this.verifyError = verifyError;
        }

        private static String verifyErrorMessage(final int verifyError) {
            return verifyError == X509Utils.V_OK ?
                    "certificate verify failed" :
                    "certificate verify failed (" + X509Utils.verifyCertificateErrorString(verifyError) + ")";
        }
    }

}// SSLContext
