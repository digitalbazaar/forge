var ASSERT = require('assert');
var FORGE = require('../../lib/forge');
var HTTP = require('../../lib/http');
var MD = require('../../lib/md.all');
var PKI = require('../../lib/pki');
require('../../lib/tlssocket');

(function() {
  var _pem = {
    privateKey: '-----BEGIN RSA PRIVATE KEY-----\r\n' +
      'MIICXQIBAAKBgQDL0EugUiNGMWscLAVM0VoMdhDZEJOqdsUMpx9U0YZI7szokJqQ\r\n' +
      'NIwokiQ6EonNnWSMlIvy46AhnlRYn+ezeTeU7eMGTkP3VF29vXBo+dLq5e+8VyAy\r\n' +
      'Q3FzM1wI4ts4hRACF8w6mqygXQ7i/SDu8/rXqRGtvnM+z0MYDdKo80efzwIDAQAB\r\n' +
      'AoGAIzkGONi5G+JifmXlLJdplom486p3upf4Ce2/7mqfaG9MnkyPSairKD/JXvfh\r\n' +
      'NNWkkN8DKKDKBcVVElPgORYT0qwrWc7ueLBMUCbRXb1ZyfEulimG0R3kjUh7NYau\r\n' +
      'DaIkVgfykXGSQMZx8FoaT6L080zd+0emKDDYRrb+/kgJNJECQQDoUZoiC2K/DWNY\r\n' +
      'h3/ppZ0ane2y4SBmJUHJVMPQ2CEgxsrJTxet668ckNCKaOP/3VFPoWC41f17DvKq\r\n' +
      'noYINNntAkEA4JbZBZBVUrQFhHlrpXT4jzqtO2RlKZzEq8qmFZfEErxOT1WMyyCi\r\n' +
      'lAQ5gUKardo1Kf0omC8Xq/uO9ZYdED55KwJBALs6cJ65UFaq4oLJiQPzLd7yokuE\r\n' +
      'dcj8g71PLBTW6jPxIiMFNA89nz3FU9wIVp+xbMNhSoMMKqIPVPC+m0Rn260CQQDA\r\n' +
      'I83fWK/mZWUjBM33a68KumRiH238v8XyQxj7+C8i6D8G2GXvkigFAehAkb7LZZd+\r\n' +
      'KLuGFyPlWv3fVWHf99KpAkBQFKk3MRMl6IGJZUEFQe4l5whm8LkGU4acSqv9B3xt\r\n' +
      'qROkCrsFrMPqjuuzEmyHoQZ64r2PLJg7FOuyhBnQUOt4\r\n' +
      '-----END RSA PRIVATE KEY-----\r\n',
    publicKey: '-----BEGIN PUBLIC KEY-----\r\n' +
      'MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDL0EugUiNGMWscLAVM0VoMdhDZ\r\n' +
      'EJOqdsUMpx9U0YZI7szokJqQNIwokiQ6EonNnWSMlIvy46AhnlRYn+ezeTeU7eMG\r\n' +
      'TkP3VF29vXBo+dLq5e+8VyAyQ3FzM1wI4ts4hRACF8w6mqygXQ7i/SDu8/rXqRGt\r\n' +
      'vnM+z0MYDdKo80efzwIDAQAB\r\n' +
      '-----END PUBLIC KEY-----\r\n',
    certificate: '-----BEGIN CERTIFICATE-----\r\n' +
      'MIIDIjCCAougAwIBAgIJANE2aHSbwpaRMA0GCSqGSIb3DQEBBQUAMGoxCzAJBgNV\r\n' +
      'BAYTAlVTMREwDwYDVQQIEwhWaXJnaW5pYTETMBEGA1UEBxMKQmxhY2tzYnVyZzEN\r\n' +
      'MAsGA1UEChMEVGVzdDENMAsGA1UECxMEVGVzdDEVMBMGA1UEAxMMbXlzZXJ2ZXIu\r\n' +
      'Y29tMB4XDTEwMDYxOTE3MzYyOFoXDTExMDYxOTE3MzYyOFowajELMAkGA1UEBhMC\r\n' +
      'VVMxETAPBgNVBAgTCFZpcmdpbmlhMRMwEQYDVQQHEwpCbGFja3NidXJnMQ0wCwYD\r\n' +
      'VQQKEwRUZXN0MQ0wCwYDVQQLEwRUZXN0MRUwEwYDVQQDEwxteXNlcnZlci5jb20w\r\n' +
      'gZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBAMvQS6BSI0YxaxwsBUzRWgx2ENkQ\r\n' +
      'k6p2xQynH1TRhkjuzOiQmpA0jCiSJDoSic2dZIyUi/LjoCGeVFif57N5N5Tt4wZO\r\n' +
      'Q/dUXb29cGj50url77xXIDJDcXMzXAji2ziFEAIXzDqarKBdDuL9IO7z+tepEa2+\r\n' +
      'cz7PQxgN0qjzR5/PAgMBAAGjgc8wgcwwHQYDVR0OBBYEFPV1Y+DHXW6bA/r9sv1y\r\n' +
      'NJ8jAwMAMIGcBgNVHSMEgZQwgZGAFPV1Y+DHXW6bA/r9sv1yNJ8jAwMAoW6kbDBq\r\n' +
      'MQswCQYDVQQGEwJVUzERMA8GA1UECBMIVmlyZ2luaWExEzARBgNVBAcTCkJsYWNr\r\n' +
      'c2J1cmcxDTALBgNVBAoTBFRlc3QxDTALBgNVBAsTBFRlc3QxFTATBgNVBAMTDG15\r\n' +
      'c2VydmVyLmNvbYIJANE2aHSbwpaRMAwGA1UdEwQFMAMBAf8wDQYJKoZIhvcNAQEF\r\n' +
      'BQADgYEARdH2KOlJWTC1CS2y/PAvg4uiM31PXMC1hqSdJlnLM1MY4hRfuf9VyTeX\r\n' +
      'Y6FdybcyDLSxKn9id+g9229ci9/s9PI+QmD5vXd8yZyScLc2JkYB4GC6+9D1+/+x\r\n' +
      's2hzMxuK6kzZlP+0l9LGcraMQPGRydjCARZZm4Uegln9rh85XFQ=\r\n' +
      '-----END CERTIFICATE-----\r\n'
  };

  // see GHSA-9qhm-wq3j-j774 and PoC in /tests/pocs/
  describe('http host name checks', function() {
    before(function() {
      // `http.createClient()` needs a global `URL`: Node.js 10 or later
      if(typeof URL === 'undefined') {
        this.skip();
      }
    });

    // gets the TLS options of a client for a url
    function _getTlsOptions(url, options) {
      var wrapSocket = FORGE.tls.wrapSocket;
      var tlsOptions = null;
      FORGE.tls.wrapSocket = function(options) {
        tlsOptions = options;
        return wrapSocket.apply(this, arguments);
      };
      try {
        HTTP.createClient({
          url: url,
          caCerts: [],
          persistCookies: false,
          verify: options && options.verify,
          socketPool: {
            flashApi: null,
            createSocket: function() {
              return {id: 1, destroy: function() {}};
            }
          }
        });
      } finally {
        FORGE.tls.wrapSocket = wrapSocket;
      }
      return tlsOptions;
    }

    function _create(cn, extensions) {
      var cert = PKI.createCertificate();
      cert.publicKey = PKI.publicKeyFromPem(_pem.publicKey);
      cert.setSubject(cn === null ?
        [{name: 'organizationName', value: 'a'}] :
        [{name: 'commonName', value: cn}]);
      cert.setIssuer([{name: 'commonName', value: 'ca'}]);
      cert.setExtensions(extensions);
      cert.sign(PKI.privateKeyFromPem(_pem.privateKey), MD.sha256.create());
      return PKI.certificateFromPem(PKI.certificateToPem(cert));
    }

    // checks a certificate with the given common name and alternative names
    function _verify(url, cn, dnsNames, ips) {
      var altNames = (dnsNames || []).map(function(name) {
        return {type: 2, value: name};
      }).concat((ips || []).map(function(ip) {
        return {type: 7, ip: ip};
      }));
      var cert = _create(cn, altNames.length === 0 ?
        [] : [{name: 'subjectAltName', altNames: altNames}]);
      return _check(url, cert);
    }

    function _check(url, cert) {
      var rval = _getTlsOptions(url).verify(null, true, 0, [cert]);
      if(rval !== true) {
        ASSERT.equal(
          rval.message, 'Certificate name does not match url host.');
      }
      return rval === true;
    }

    it('should ignore the common name if there are DNS names', function() {
      ASSERT.equal(
        _verify('https://a.example', 'a.example', ['b.example']), false);
      ASSERT.equal(
        _verify('https://a.example.', 'a.example.', ['b.example']), false);
      ASSERT.equal(
        _verify('https://b.example', 'a.example', ['b.example']), true);
      // names of other types don't count
      ASSERT.equal(
        _verify('https://a.example', 'a.example', [], ['10.0.0.1']), true);
    });

    it('should check all DNS names', function() {
      var names = ['a.example', 'B.example', 'c.example.'];
      ASSERT.equal(_verify('https://a.example', 'x', names), true);
      ASSERT.equal(_verify('https://b.example', 'x', names), true);
      ASSERT.equal(_verify('https://c.example', 'x', names), true);
      ASSERT.equal(_verify('https://a.example.', 'x', names), true);
      ASSERT.equal(_verify('https://d.example', 'x', names), false);
      ASSERT.equal(_verify('https://a.a.example', 'x', names), false);
      ASSERT.equal(_verify('https://a.example', null, names), true);
    });

    it('should use the common name if there are no DNS names', function() {
      ASSERT.equal(_verify('https://a.example', 'a.example'), true);
      ASSERT.equal(_verify('https://a.example', 'A.Example'), true);
      ASSERT.equal(_verify('https://a.example', 'b.example'), false);
      ASSERT.equal(_verify('https://a.example', null), false);
      // no wildcards, as before
      ASSERT.equal(_verify('https://a.b.example', '*.b.example'), false);
      // U+212A is 'k' in lower case, but not the same host
      ASSERT.equal(_verify('https://k.example', '\u212a.example'), false);
    });

    it('should only match one label with a wildcard', function() {
      var names = ['*.b.example'];
      ASSERT.equal(_verify('https://a.b.example', 'x', names), true);
      ASSERT.equal(_verify('https://A.B.example.', 'x', names), true);
      ASSERT.equal(_verify('https://b.example', 'x', names), false);
      ASSERT.equal(_verify('https://a.a.b.example', 'x', names), false);
      ASSERT.equal(_verify('https://a.c.example', 'x', names), false);
      // only as the whole first label, and not below a top level domain
      [
        'a*.b.example', '*a.b.example', 'ab.*.example', '*', '*.example',
        '*.*.example', '.b.example', '*b.example', ''
      ].forEach(function(name) {
        ASSERT.equal(_verify('https://ab.b.example', 'x', [name]), false);
        ASSERT.equal(_verify('https://b.example', 'x', [name]), false);
      });
    });

    it('should only match IP addresses with IP addresses', function() {
      var ips = ['10.0.0.1', '2001:db8::1'];
      ASSERT.equal(_verify('https://10.0.0.1', 'x', [], ips), true);
      ASSERT.equal(_verify('https://[2001:db8::1]', 'x', [], ips), true);
      ASSERT.equal(
        _verify('https://[2001:DB8:0:0::1]:444', 'x', [], ips), true);
      ASSERT.equal(_verify('https://10.0.0.2', 'x', [], ips), false);
      ASSERT.equal(_verify('https://[2001:db8::2]', 'x', [], ips), false);
      // not with a common name or DNS name
      ASSERT.equal(_verify('https://10.0.0.1', '10.0.0.1'), false);
      ASSERT.equal(
        _verify('https://10.0.0.1', '10.0.0.1', ['10.0.0.1']), false);
      ASSERT.equal(_verify('https://10.0.0.1', 'x', ['*.0.0.1']), false);
    });

    it('should not use names in a deprecated extension', function() {
      var der = FORGE.asn1.toDer(FORGE.asn1.create(
        FORGE.asn1.Class.UNIVERSAL, FORGE.asn1.Type.SEQUENCE, true, [
          FORGE.asn1.create(
            FORGE.asn1.Class.CONTEXT_SPECIFIC, 2, false, 'b.example')
        ])).getBytes();
      var cert = _create('a.example', [{id: '2.5.29.7', value: der}]);
      ASSERT.equal(_check('https://a.example', cert), true);
      ASSERT.equal(_check('https://b.example', cert), false);
    });

    it('should keep errors and only check the first certificate', function() {
      var cert = _create('a.example', []);
      var verify = _getTlsOptions('https://a.example').verify;
      ASSERT.equal(verify(null, 42, 0, [cert]), 42);
      verify = _getTlsOptions('https://b.example').verify;
      ASSERT.equal(verify(null, 42, 0, [cert]), 42);
      ASSERT.equal(verify(null, true, 1, [cert, cert]), true);
      // not used if there is a custom callback
      var custom = function() {};
      ASSERT.equal(
        _getTlsOptions('https://b.example', {verify: custom}).verify, custom);
    });
  });

  describe('http sockets', function() {
    before(function() {
      // `http.createClient()` needs a global `URL`: Node.js 10 or later
      if(typeof URL === 'undefined') {
        this.skip();
      }
    });

    // creates a client with one socket that calls its handlers right away
    function _createClient(url, options) {
      var input = FORGE.util.createBuffer();
      var socket = {
        id: 1,
        up: false,
        fail: !!options,
        sent: '',
        connect: function(options) {
          socket.host = options.host;
          socket.port = options.port;
          if(socket.fail) {
            socket.error({id: 1, type: 'ioError', message: 'refused'});
            return socket.closed({id: 1, type: 'close'});
          }
          socket.up = true;
          socket.connected({id: 1, type: 'connect'});
        },
        close: function() {
          if(socket.up) {
            socket.up = false;
            socket.closed({id: 1, type: 'close'});
          }
        },
        destroy: function() {},
        isConnected: function() {
          return socket.up;
        },
        send: function(bytes) {
          socket.sent += bytes;
          return true;
        },
        receive: function(count) {
          return input.getBytes(count);
        },
        respond: function(bytes) {
          input.putBytes(bytes);
          socket.data({id: 1, bytesAvailable: input.length()});
        }
      };
      var client = HTTP.createClient({
        url: url,
        caCerts: [],
        persistCookies: false,
        primeTlsSockets: !!options,
        socketPool: {
          flashApi: null,
          createSocket: function() {
            return socket;
          }
        }
      });
      var log = [];
      return {
        client: client,
        socket: socket,
        log: log,
        send: function() {
          client.send({
            request: HTTP.createRequest({method: 'GET', path: '/'}),
            bodyReady: function(e) {
              log.push(e.response.body);
            },
            error: function(e) {
              log.push(e.message);
            }
          });
        }
      };
    }

    var response = 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n';

    it('should use the host and port of the URL', function() {
      [
        ['http://a.example', '80', 'a.example'],
        ['http://a.example:80', '80', 'a.example'],
        ['http://a.example:443', '443', 'a.example:443'],
        ['http://a.example:8080/path', '8080', 'a.example:8080']
      ].forEach(function(test) {
        var end = _createClient(test[0]);
        end.send();
        ASSERT.equal(end.socket.host, 'a.example');
        ASSERT.equal(end.socket.port, test[1]);
        ASSERT.ok(
          end.socket.sent.indexOf('\r\nHost: ' + test[2] + '\r\n') !== -1);
      });
      var end = _createClient('https://a.example');
      end.send();
      ASSERT.equal(end.socket.port, '443');
    });

    it('should connect again if the server closed the connection', function() {
      var end = _createClient('http://a.example');
      ['aa', 'bb'].forEach(function(body) {
        end.send();
        end.socket.respond(response + body);
        end.socket.close();
        ASSERT.equal(end.client.idle.length, 1);
      });
      ASSERT.deepEqual(end.log, ['aa', 'bb']);
    });

    it('should close an idle connection with other data', function() {
      var end = _createClient('http://a.example');
      end.send();
      end.socket.respond(response + 'aa');
      end.socket.respond(response + 'bb');
      ASSERT.equal(end.socket.up, false);
      ASSERT.equal(end.client.idle.length, 1);
      end.send();
      end.socket.respond(response + 'cc');
      ASSERT.deepEqual(end.log, ['aa', 'cc']);
    });

    it('should use a socket that failed to connect early', function() {
      var end = _createClient('https://a.example', {prime: true});
      ASSERT.equal(end.client.idle.length, 1);
      end.send();
      ASSERT.deepEqual(end.log, ['refused']);
    });

    it('should set the session cache of a TLS socket', function() {
      var socket = FORGE.tls.wrapSocket({socket: {id: 1}});
      socket.setSessionCache({});
    });
  });
})();
