var ASSERT = require('assert');
var forge = require('../../lib/forge');
require('../../lib/tls');
require('../../lib/tlssocket');
require('../../lib/aesCipherSuites');
require('../../lib/util');

(function() {
  describe('tls', function() {

    function createCertificate(cn, data) {
      var keys = forge.pki.rsa.generateKeyPair(512);
      var cert = forge.pki.createCertificate();
      cert.publicKey = keys.publicKey;
      cert.serialNumber = '01';
      cert.validity.notBefore = new Date();
      cert.validity.notAfter = new Date();
      cert.validity.notAfter.setFullYear(
        cert.validity.notBefore.getFullYear() + 1);
      var attrs = [{
        name: 'commonName',
        value: cn
      }, {
        name: 'countryName',
        value: 'US'
      }, {
        shortName: 'ST',
        value: 'Virginia'
      }, {
        name: 'localityName',
        value: 'Blacksburg'
      }, {
        name: 'organizationName',
        value: 'Test'
      }, {
        shortName: 'OU',
        value: 'Test'
      }];
      cert.setSubject(attrs);
      cert.setIssuer(attrs);
      cert.setExtensions([{
        name: 'basicConstraints',
        cA: true
      }, {
        name: 'keyUsage',
        keyCertSign: true,
        digitalSignature: true,
        nonRepudiation: true,
        keyEncipherment: true,
        dataEncipherment: true
      }, {
        name: 'subjectAltName',
        altNames: [{
          type: 6, // URI
          value: 'https://myuri.com/webid#me'
        }]
      }]);
      cert.sign(keys.privateKey);
      data[cn] = {
        cert: forge.pki.certificateToPem(cert),
        privateKey: forge.pki.privateKeyToPem(keys.privateKey)
      };
    }

    it('should test TLS 1.0 PRF', function() {
      // Note: This test vector is originally from:
      // http://www.imc.org/ietf-tls/mail-archive/msg01589.html
      // But that link is now dead.
      var secret = forge.util.createBuffer().fillWithByte(0xAB, 48).getBytes();
      var seed = forge.util.createBuffer().fillWithByte(0xCD, 64).getBytes();
      var bytes = forge.tls.prf_tls1(secret, 'PRF Testvector', seed, 104);
      var expect =
        'd3d4d1e349b5d515044666d51de32bab258cb521' +
        'b6b053463e354832fd976754443bcf9a296519bc' +
        '289abcbc1187e4ebd31e602353776c408aafb74c' +
        'bc85eff69255f9788faa184cbb957a9819d84a5d' +
        '7eb006eb459d3ae8de9810454b8b2d8f1afbc655' +
        'a8c9a013';
      ASSERT.equal(bytes.toHex(), expect);
    });

    it('should establish a TLS connection and transfer data', function(done) {
      var end = {};
      var data = {};

      createCertificate('server', data);
      createCertificate('client', data);
      data.client.connection = {};
      data.server.connection = {};

      end.client = forge.tls.createConnection({
        server: false,
        caStore: [data.server.cert],
        sessionCache: {},
        cipherSuites: [
          forge.tls.CipherSuites.TLS_RSA_WITH_AES_128_CBC_SHA,
          forge.tls.CipherSuites.TLS_RSA_WITH_AES_256_CBC_SHA],
        virtualHost: 'server',
        verify: function(c, verified, depth, certs) {
          data.client.connection.commonName =
            certs[0].subject.getField('CN').value;
          data.client.connection.certVerified = verified;
          return true;
        },
        connected: function(c) {
          c.prepare('Hello Server');
        },
        getCertificate: function(c, hint) {
          return data.client.cert;
        },
        getPrivateKey: function(c, cert) {
          return data.client.privateKey;
        },
        tlsDataReady: function(c) {
          end.server.process(c.tlsData.getBytes());
        },
        dataReady: function(c) {
          data.client.connection.data = c.data.getBytes();
          c.close();
        },
        closed: function(c) {
          ASSERT.equal(data.client.connection.commonName, 'server');
          ASSERT.equal(data.client.connection.certVerified, true);
          ASSERT.equal(data.client.connection.data, 'Hello Client');
          done();
        },
        error: function(c, error) {
          ASSERT.equal(error.message, undefined);
        }
      });

      end.server = forge.tls.createConnection({
        server: true,
        caStore: [data.client.cert],
        sessionCache: {},
        cipherSuites: [
          forge.tls.CipherSuites.TLS_RSA_WITH_AES_128_CBC_SHA,
          forge.tls.CipherSuites.TLS_RSA_WITH_AES_256_CBC_SHA],
        connected: function(c) {
        },
        verifyClient: true,
        verify: function(c, verified, depth, certs) {
          data.server.connection.commonName =
            certs[0].subject.getField('CN').value;
          data.server.connection.certVerified = verified;
          return true;
        },
        getCertificate: function(c, hint) {
          data.server.connection.certHint = hint[0];
          return data.server.cert;
        },
        getPrivateKey: function(c, cert) {
          return data.server.privateKey;
        },
        tlsDataReady: function(c) {
          end.client.process(c.tlsData.getBytes());
        },
        dataReady: function(c) {
          data.server.connection.data = c.data.getBytes();
          c.prepare('Hello Client');
          c.close();
        },
        closed: function(c) {
          ASSERT.equal(data.server.connection.certHint, 'server');
          ASSERT.equal(data.server.connection.commonName, 'client');
          ASSERT.equal(data.server.connection.certVerified, true);
          ASSERT.equal(data.server.connection.data, 'Hello Server');
        },
        error: function(c, error) {
          ASSERT.equal(error.message, undefined);
        }
      });

      end.client.handshake();

    });

    it('should use TLS v1.1 by default and not downgrade to 1.0 if client requested 1.1', function(done) {
      /* This test covers a bug in which TLS server upon reception ClientHello with TLS v1.1
      downgraded TLS to 1.0 for no reason.
       */
      var end = {};
      var data = {};

      createCertificate('server', data);
      createCertificate('client', data);
      data.client.connection = {};
      data.server.connection = {};

      end.client = forge.tls.createConnection({
        server: false,
        caStore: [data.server.cert],
        sessionCache: {},
        cipherSuites: [
          forge.tls.CipherSuites.TLS_RSA_WITH_AES_128_CBC_SHA,
          forge.tls.CipherSuites.TLS_RSA_WITH_AES_256_CBC_SHA],
        virtualHost: 'server',
        verify: function(c, verified, depth, certs) {
          return true;
        },
        connected: function(c) {
          data.client.version = c.version;
        },
        getCertificate: function(c, hint) {
          return data.client.cert;
        },
        getPrivateKey: function(c, cert) {
          return data.client.privateKey;
        },
        tlsDataReady: function(c) {
          end.server.process(c.tlsData.getBytes());
        },
        dataReady: function(c) {
        },
        closed: function(c) {
        },
        error: function(c, error) {
          ASSERT.equal(error.message, undefined);
        }
      });

      end.server = forge.tls.createConnection({
        server: true,
        caStore: [data.client.cert],
        sessionCache: {},
        cipherSuites: [
          forge.tls.CipherSuites.TLS_RSA_WITH_AES_128_CBC_SHA,
          forge.tls.CipherSuites.TLS_RSA_WITH_AES_256_CBC_SHA],
        connected: function(c) {
          data.server.version = c.version;
          c.close();
        },
        verifyClient: true,
        verify: function(c, verified, depth, certs) {
          return true;
        },
        getCertificate: function(c, hint) {
          return data.server.cert;
        },
        getPrivateKey: function(c, cert) {
          return data.server.privateKey;
        },
        tlsDataReady: function(c) {
          end.client.process(c.tlsData.getBytes());
        },
        dataReady: function(c) {
        },
        closed: function(c) {
          ASSERT.deepEqual(data.client.version, forge.tls.Versions.TLS_1_1);
          ASSERT.deepEqual(data.server.version, forge.tls.Versions.TLS_1_1);
          done();
        },
        error: function(c, error) {
          ASSERT.equal(error.message, undefined);
        }
      });

      end.client.handshake();

    });

    // see GHSA-hqq3-7jhf-c5jx
    describe('record processing', function() {
      // enough records to exhaust the call stack if each record is handled
      // one call level deeper than the previous one
      var COUNT = 50000;

      // heartbeat_request and heartbeat_response with empty payloads
      var HB_REQUEST = forge.util.hexToBytes('1803010003010000');
      var HB_RESPONSE = forge.util.hexToBytes('1803010003020000');
      // fatal handshake_failure alert
      var ALERT = forge.util.hexToBytes('15030100020228');

      function repeat(bytes, count) {
        var b = forge.util.createBuffer();
        for(var i = 0; i < count; ++i) {
          b.putBytes(bytes);
        }
        return b.getBytes();
      }

      // TLS 1.0 record
      function record(type, fragment) {
        var b = forge.util.createBuffer();
        b.putByte(type);
        b.putByte(3);
        b.putByte(1);
        b.putInt16(fragment.length);
        b.putBytes(fragment);
        return b.getBytes();
      }

      function createConnection(server, log) {
        return forge.tls.createConnection({
          server: server,
          verify: function() {
            return true;
          },
          tlsDataReady: function(c) {
            c.tlsData.getBytes();
          },
          dataReady: function(c) {
            c.data.getBytes();
          },
          heartbeatReceived: function() {
            log.heartbeats++;
            if(log.heartbeats === 1 && log.throwOnFirstHeartbeat) {
              throw new Error('heartbeat callback failed');
            }
          },
          closed: function() {},
          error: function(c, error) {
            log.errors.push(error.message);
          }
        });
      }

      it('should process many heartbeat records as server', function() {
        var log = {heartbeats: 0, errors: []};
        var c = createConnection(true, log);
        var rval = c.process(repeat(HB_RESPONSE, COUNT) + ALERT);
        ASSERT.equal(rval, 0);
        // the alert after all heartbeat records was processed
        ASSERT.deepEqual(log.errors, ['Handshake failure.']);
      });

      it('should process many heartbeat records as client', function() {
        var log = {heartbeats: 0, errors: []};
        var c = createConnection(false, log);
        c.handshake();
        var rval = c.process(repeat(HB_REQUEST, COUNT) + ALERT);
        ASSERT.equal(rval, 0);
        ASSERT.deepEqual(log.errors, ['Handshake failure.']);
      });

      it('should process a message fragmented over many records', function() {
        var log = {heartbeats: 0, errors: []};
        var c = createConnection(true, log);
        // ClientHello header announcing a message with the maximum size, then
        // many 1-byte fragments of it
        var data = record(22, forge.util.hexToBytes('0101fffc')) +
          repeat(record(22, '\x00'), COUNT);
        var rval = c.process(data);
        ASSERT.equal(rval, 0);
        ASSERT.deepEqual(log.errors, []);
        // all records were read
        ASSERT.equal(c.input.length(), 0);
      });

      it('should process many handshake messages per record', function() {
        var log = {heartbeats: 0, errors: []};
        var c = createConnection(false, log);
        c.handshake();
        // ServerHello: TLS 1.0, new session, TLS_RSA_WITH_AES_128_CBC_SHA
        var b = forge.util.createBuffer();
        b.putBytes(forge.util.hexToBytes('0301'));
        b.fillWithByte(0, 32);
        b.putBytes(forge.util.hexToBytes('00002f00'));
        var serverHello = forge.util.hexToBytes('02') +
          forge.util.int32ToBytes(b.length()).substr(1) + b.getBytes();
        // records full of 4-byte HelloRequest messages
        var helloRequests = repeat(
          record(22, repeat(forge.util.hexToBytes('00000000'), 4096)),
          Math.ceil(COUNT / 4096));
        var rval = c.process(record(22, serverHello) + helloRequests + ALERT);
        ASSERT.equal(rval, 0);
        ASSERT.deepEqual(log.errors, ['Handshake failure.']);
      });

      it('should process records split across calls', function() {
        var log = {heartbeats: 0, errors: []};
        var c = createConnection(true, log);
        var data = repeat(HB_RESPONSE, 3) + ALERT;
        var rvals = [];
        for(var i = 0; i < data.length; ++i) {
          rvals.push(c.process(data.charAt(i)));
        }
        // bytes needed for the next header or fragment, 0 when complete
        ASSERT.deepEqual(rvals.slice(0, 8), [4, 3, 2, 1, 3, 2, 1, 0]);
        ASSERT.deepEqual(log.errors, ['Handshake failure.']);
      });

      it('should continue processing after a callback throws', function() {
        var log = {heartbeats: 0, errors: [], throwOnFirstHeartbeat: true};
        var c = createConnection(false, log);
        c.expectedHeartbeatPayload = '';
        ASSERT.throws(function() {
          c.process(repeat(HB_RESPONSE, 2) + ALERT);
        }, /heartbeat callback failed/);
        ASSERT.equal(log.heartbeats, 1);
        ASSERT.deepEqual(log.errors, []);
        // the remaining buffered records are still processed
        ASSERT.equal(c.process(), 0);
        ASSERT.equal(log.heartbeats, 2);
        ASSERT.deepEqual(log.errors, ['Handshake failure.']);
      });
    });

    // see GHSA-mvv2-m5qf-cfcc and PoC in /tests/pocs/
    describe('AES-CBC record decryption', function() {
      function createMode() {
        return {
          sequenceNumber: [0, 0],
          macKey: forge.util.createBuffer().fillWithByte(0x6d, 20).getBytes(),
          updateSequenceNumber: function() {
            ++this.sequenceNumber[1];
          }
        };
      }

      function createState(entity) {
        var key = forge.util.createBuffer().fillWithByte(0x6b, 16).getBytes();
        var state = {read: createMode(), write: createMode()};
        var suite = forge.tls.CipherSuites.TLS_RSA_WITH_AES_128_CBC_SHA;
        suite.initConnectionState(state, {entity: entity}, {
          mac_length: 20,
          keys: {
            client_write_key: key,
            server_write_key: key,
            client_write_IV: key,
            server_write_IV: key
          }
        });
        return state;
      }

      function createRecord(minor, fragment) {
        return {
          type: forge.tls.ContentType.application_data,
          version: {major: 3, minor: minor},
          length: fragment.length,
          fragment: forge.util.createBuffer(fragment)
        };
      }

      [forge.tls.Versions.TLS_1_0, forge.tls.Versions.TLS_1_1].forEach(
        function(version) {
          var name = 'TLS 1.' + (version.minor - 1);

          it('should decrypt a ' + name + ' record', function() {
            var server = createState(forge.tls.ConnectionEnd.server);
            var client = createState(forge.tls.ConnectionEnd.client);
            var record = createRecord(version.minor, 'hello');
            ASSERT.equal(
              server.write.cipherFunction(record, server.write), true);
            ASSERT.equal(
              client.read.cipherFunction(record, client.read), true);
            ASSERT.equal(record.fragment.bytes(), 'hello');
          });

          it('should fail on short ' + name + ' records', function() {
            [0, 1, 15, 16, 17, 31].forEach(function(length) {
              var client = createState(forge.tls.ConnectionEnd.client);
              var record = createRecord(version.minor,
                forge.util.createBuffer().fillWithByte(0, length).getBytes());
              ASSERT.equal(
                client.read.cipherFunction(record, client.read), false);
            });
          });
        });
    });

    // see GHSA-8hrf-8g6f-7xwp
    describe('fragmented handshake messages', function() {
      // TLS 1.0 record
      function record(type, fragment) {
        var b = forge.util.createBuffer();
        b.putByte(type);
        b.putByte(3);
        b.putByte(1);
        b.putInt16(fragment.length);
        b.putBytes(fragment);
        return b.getBytes();
      }

      function createConnection(server, log) {
        var c = forge.tls.createConnection({
          server: server,
          verify: function() {
            return true;
          },
          tlsDataReady: function(c) {
            log.sent += c.tlsData.getBytes();
          },
          dataReady: function(c) {
            c.data.getBytes();
          },
          closed: function() {},
          error: function(c, error) {
            log.errors.push(error.message);
          }
        });
        if(!server) {
          c.handshake();
          // drop the ClientHello
          log.sent = '';
        }
        return c;
      }

      // start of a handshake message (ClientHello or ServerHello) announcing
      // more bytes than the record holds
      function firstFragment(server) {
        return record(22, forge.util.hexToBytes(
          (server ? '01' : '02') + '000010' + '0301'));
      }

      var interleaved = {
        change_cipher_spec: record(20, '\x01'),
        alert: record(21, forge.util.hexToBytes('0228')),
        application_data: record(23, 'data'),
        heartbeat: record(24, forge.util.hexToBytes('010000'))
      };

      [true, false].forEach(function(server) {
        var mode = server ? 'server' : 'client';
        Object.keys(interleaved).forEach(function(name) {
          it('should fail on ' + name + ' in a fragmented message (' + mode +
            ')', function() {
            var log = {sent: '', errors: []};
            var c = createConnection(server, log);
            ASSERT.doesNotThrow(function() {
              c.process(firstFragment(server) + interleaved[name]);
            });
            ASSERT.deepEqual(log.errors, ['Invalid fragmented record.']);
            ASSERT.equal(c.fail, true);
            // fatal unexpected_message alert
            var alert = forge.util.createBuffer(log.sent);
            ASSERT.equal(alert.getByte(), 21);
            alert.getBytes(4);
            ASSERT.equal(alert.bytes(), forge.util.hexToBytes('020a'));
            // further input is ignored
            ASSERT.equal(c.process(interleaved[name]), 0);
            ASSERT.deepEqual(log.errors, ['Invalid fragmented record.']);
          });
        });

        it('should accept continuation records (' + mode + ')', function() {
          var log = {sent: '', errors: []};
          var c = createConnection(server, log);
          var rval = c.process(firstFragment(server) + record(22, '\x00'));
          ASSERT.equal(rval, 0);
          ASSERT.deepEqual(log.errors, []);
          ASSERT.equal(c.fail, false);
          ASSERT.equal(log.sent, '');
        });
      });
    });

    describe('missing server certificate', function() {
      // see GHSA-525v-9gp9-w22h
      // drop handshake messages of a type from plaintext TLS records
      function _dropMessages(bytes, type) {
        var b = forge.util.createBuffer(bytes);
        var out = '';
        while(b.length() > 0) {
          var contentType = b.getByte();
          var version = b.getBytes(2);
          var fragment = b.getBytes(b.getInt16());
          if(contentType === forge.tls.ContentType.handshake) {
            var h = forge.util.createBuffer(fragment);
            fragment = '';
            while(h.length() > 0) {
              var msgType = h.getByte();
              var length = h.getInt24();
              var body = h.getBytes(length);
              if(msgType !== type) {
                fragment += String.fromCharCode(msgType) +
                  forge.util.int32ToBytes(length).substr(1) + body;
              }
            }
          }
          out += String.fromCharCode(contentType) + version +
            forge.util.int32ToBytes(fragment.length).substr(2) + fragment;
        }
        return out;
      }

      var keys = forge.pki.rsa.generateKeyPair(512);
      var cert = forge.pki.createCertificate();
      cert.publicKey = keys.publicKey;
      cert.serialNumber = '01';
      cert.validity.notBefore = new Date();
      cert.validity.notAfter = new Date();
      cert.validity.notAfter.setFullYear(
        cert.validity.notBefore.getFullYear() + 1);
      cert.setSubject([{name: 'commonName', value: 'server'}]);
      cert.setIssuer([{name: 'commonName', value: 'server'}]);
      cert.sign(keys.privateKey);
      var serverCert = forge.pki.certificateToPem(cert);
      var serverKey = forge.pki.privateKeyToPem(keys.privateKey);

      [false, true].forEach(function(accept) {
        it('should fail when the server sends no certificate (verify ' +
          (accept ? 'accepts' : 'rejects') + ')', function() {
          var end = {};
          var verified = [];
          var errors = [];
          end.client = forge.tls.createConnection({
            server: false,
            caStore: [serverCert],
            verify: function(c, status, depth, certs) {
              verified.push([status, depth, certs.length]);
              return accept ? true : status;
            },
            connected: function() {},
            tlsDataReady: function(c) {
              end.server.process(c.tlsData.getBytes());
            },
            dataReady: function() {},
            closed: function() {},
            error: function(c, error) {
              errors.push(error.message);
            }
          });
          end.server = forge.tls.createConnection({
            server: true,
            getCertificate: function() {
              return serverCert;
            },
            getPrivateKey: function() {
              return serverKey;
            },
            connected: function() {},
            tlsDataReady: function(c) {
              // remove the Certificate message
              end.client.process(_dropMessages(c.tlsData.getBytes(),
                forge.tls.HandshakeType.certificate));
            },
            dataReady: function() {},
            closed: function() {},
            error: function() {}
          });

          end.client.handshake();
          ASSERT.deepEqual(verified, [[
            forge.tls.Alert.Description.insufficient_security, 0, 0]]);
          ASSERT.deepEqual(errors,
            ['No server certificate provided. Not enough security.']);
          ASSERT.equal(end.client.fail, true);
          ASSERT.equal(end.client.isConnected, false);
        });
      });
    });

    describe('ServerHello compression method', function() {
      // see GHSA-w4xr-hqv8-ch44
      // set the compression method of the ServerHello in plaintext TLS
      // records (ServerHello body: version, random, session_id,
      // cipher_suite, compression_method)
      function _setCompressionMethod(bytes, method) {
        var b = forge.util.createBuffer(bytes);
        var out = '';
        while(b.length() > 0) {
          var header = b.getBytes(3);
          var fragment = b.getBytes(b.getInt16());
          if(header.charCodeAt(0) === forge.tls.ContentType.handshake &&
            fragment.charCodeAt(0) === forge.tls.HandshakeType.server_hello) {
            var offset = 4 + 2 + 32;
            offset += 1 + fragment.charCodeAt(offset) + 2;
            fragment = fragment.substr(0, offset) +
              String.fromCharCode(method) + fragment.substr(offset + 1);
          }
          out += header + forge.util.int32ToBytes(fragment.length).substr(2) +
            fragment;
        }
        return out;
      }

      var keys = forge.pki.rsa.generateKeyPair(512);
      var cert = forge.pki.createCertificate();
      cert.publicKey = keys.publicKey;
      cert.serialNumber = '01';
      cert.validity.notBefore = new Date();
      cert.validity.notAfter = new Date();
      cert.validity.notAfter.setFullYear(
        cert.validity.notBefore.getFullYear() + 1);
      cert.setSubject([{name: 'commonName', value: 'server'}]);
      cert.setIssuer([{name: 'commonName', value: 'server'}]);
      cert.sign(keys.privateKey);
      var serverCert = forge.pki.certificateToPem(cert);
      var serverKey = forge.pki.privateKeyToPem(keys.privateKey);

      function _handshake(method) {
        var end = {};
        var log = {connected: false, errors: []};
        var first = true;
        var clientFlights = 0;
        end.client = forge.tls.createConnection({
          server: false,
          caStore: [serverCert],
          verify: function(c, verified) {
            return verified;
          },
          connected: function() {
            log.connected = true;
          },
          tlsDataReady: function(c) {
            var bytes = c.tlsData.getBytes();
            // when the handshake should fail, only send the ClientHello, so
            // the server's reaction to the client's alert doesn't reach the
            // client while it is still processing the ServerHello
            if(clientFlights++ === 0 ||
              method === forge.tls.CompressionMethod.none) {
              end.server.process(bytes);
            }
          },
          dataReady: function() {},
          closed: function() {},
          error: function(c, error) {
            log.errors.push(error.message);
          }
        });
        end.server = forge.tls.createConnection({
          server: true,
          getCertificate: function() {
            return serverCert;
          },
          getPrivateKey: function() {
            return serverKey;
          },
          connected: function() {},
          tlsDataReady: function(c) {
            var bytes = c.tlsData.getBytes();
            if(first) {
              // change the server's first flight
              first = false;
              bytes = _setCompressionMethod(bytes, method);
            }
            end.client.process(bytes);
          },
          dataReady: function() {},
          closed: function() {},
          error: function() {}
        });
        end.client.handshake();
        log.fail = end.client.fail;
        return log;
      }

      it('should connect with no compression', function() {
        var log = _handshake(forge.tls.CompressionMethod.none);
        ASSERT.deepEqual(log.errors, []);
        ASSERT.equal(log.connected, true);
      });

      [forge.tls.CompressionMethod.deflate, 0xff].forEach(function(method) {
        it('should fail on compression method ' + method, function() {
          var log = _handshake(method);
          ASSERT.deepEqual(log.errors, ['Unsupported compression method.']);
          ASSERT.equal(log.fail, true);
          ASSERT.equal(log.connected, false);
        });
      });
    });

    describe('heartbeat', function() {
      // heartbeat_request with payload 'abc'
      var REQUEST = forge.util.hexToBytes('1803010006010003616263');

      function createConnection(server, log) {
        return forge.tls.createConnection({
          server: server,
          verify: function() {
            return true;
          },
          tlsDataReady: function(c) {
            log.sent += c.tlsData.getBytes();
          },
          dataReady: function(c) {
            c.data.getBytes();
          },
          closed: function() {},
          error: function(c, error) {
            log.errors.push(error.message);
          }
        });
      }

      it('should ignore heartbeat requests before a handshake', function() {
        // server before ClientHello, client before handshake()
        [true, false].forEach(function(server) {
          var log = {sent: '', errors: []};
          var c = createConnection(server, log);
          ASSERT.equal(c.process(REQUEST + REQUEST), 0);
          ASSERT.equal(log.sent, '');
          ASSERT.deepEqual(log.errors, []);
        });
      });

      it('should ignore heartbeat requests during a handshake', function() {
        var log = {sent: '', errors: []};
        var c = createConnection(false, log);
        c.handshake();
        log.sent = '';
        ASSERT.equal(c.process(REQUEST), 0);
        ASSERT.equal(log.sent, '');
        ASSERT.deepEqual(log.errors, []);
      });

      // a connection that behaves as if the handshake was completed
      function _connected(server, log) {
        var c = createConnection(server, log);
        if(!server) {
          c.handshake();
        }
        c.open = c.isConnected = true;
        c.handshaking = false;
        c.handshakes = 1;
        log.sent = '';
        return c;
      }

      function _record(type, fragment) {
        var b = forge.util.createBuffer();
        b.putByte(type);
        b.putBytes('\x03\x01');
        b.putInt16(fragment.length);
        b.putBytes(fragment);
        return b.getBytes();
      }

      it('should ignore the padding of a heartbeat request', function() {
        // see GHSA-48r5-wwq4-2qgr
        [true, false].forEach(function(server) {
          var log = {sent: '', errors: []};
          var c = _connected(server, log);
          // the padding has the bytes of more requests
          var padding = forge.util.fillString('\x01\x00\x00', 100);
          c.process(_record(24, '\x01\x00\x03abc' + padding));
          // one response: record header, type, length, payload, padding
          ASSERT.equal(log.sent.length, 5 + 3 + 3 + 16);
          ASSERT.equal(log.sent.substr(5, 6), '\x02\x00\x03abc');
          // the next record is processed
          c.process(REQUEST);
          ASSERT.equal(log.sent.length, 2 * (5 + 3 + 3 + 16));
          ASSERT.deepEqual(log.errors, []);
        });
      });

      it('should answer HelloRequests in a record once', function() {
        var log = {sent: '', errors: []};
        var c = _connected(false, log);
        // expect application data
        c.expect = 7;
        c.process(_record(22, forge.util.fillString('\x00\x00\x00\x00', 100)));
        // no_renegotiation
        ASSERT.equal(log.sent.length, 7);
        ASSERT.equal(log.sent.substr(5), '\x01\x64');
        c.process(_record(22, '\x00\x00\x00\x00'));
        ASSERT.equal(log.sent.length, 14);
        ASSERT.deepEqual(log.errors, []);
      });

      it('should exchange heartbeats after a handshake', function(done) {
        var keys = forge.pki.rsa.generateKeyPair(512);
        var cert = forge.pki.createCertificate();
        cert.publicKey = keys.publicKey;
        cert.serialNumber = '01';
        cert.validity.notBefore = new Date();
        cert.validity.notAfter = new Date();
        cert.validity.notAfter.setFullYear(
          cert.validity.notBefore.getFullYear() + 1);
        var attrs = [{name: 'commonName', value: 'server'}];
        cert.setSubject(attrs);
        cert.setIssuer(attrs);
        cert.sign(keys.privateKey);
        var pem = forge.pki.certificateToPem(cert);

        var end = {};
        var received = {};
        end.client = forge.tls.createConnection({
          server: false,
          caStore: [pem],
          verify: function(c, verified) {
            return verified;
          },
          connected: function(c) {
            c.prepareHeartbeatRequest('from client');
          },
          tlsDataReady: function(c) {
            end.server.process(c.tlsData.getBytes());
          },
          dataReady: function(c) {
            c.data.getBytes();
          },
          heartbeatReceived: function(c, payload) {
            received.client = payload.getBytes();
            end.server.prepareHeartbeatRequest('from server');
          },
          closed: function() {},
          error: function(c, error) {
            ASSERT.equal(error.message, undefined);
          }
        });
        end.server = forge.tls.createConnection({
          server: true,
          getCertificate: function() {
            return pem;
          },
          getPrivateKey: function() {
            return forge.pki.privateKeyToPem(keys.privateKey);
          },
          connected: function() {},
          tlsDataReady: function(c) {
            end.client.process(c.tlsData.getBytes());
          },
          dataReady: function(c) {
            c.data.getBytes();
          },
          heartbeatReceived: function(c, payload) {
            received.server = payload.getBytes();
            ASSERT.equal(received.client, 'from client');
            ASSERT.equal(received.server, 'from server');
            done();
          },
          closed: function() {},
          error: function(c, error) {
            ASSERT.equal(error.message, undefined);
          }
        });
        end.client.handshake();
      });
    });

    describe('server certificate RSA key', function() {
      it('should fail if the server key is rejected', function() {
        // the certificate's public exponent is not less than the modulus,
        // so encrypting the premaster secret fails
        var keys = forge.pki.rsa.generateKeyPair(512);
        var cert = forge.pki.createCertificate();
        cert.publicKey = forge.pki.setRsaPublicKey(
          keys.publicKey.n, keys.publicKey.n);
        cert.serialNumber = '01';
        cert.validity.notBefore = new Date();
        cert.validity.notAfter = new Date();
        cert.validity.notAfter.setFullYear(
          cert.validity.notBefore.getFullYear() + 1);
        cert.setSubject([{name: 'commonName', value: 'server'}]);
        cert.setIssuer([{name: 'commonName', value: 'server'}]);
        cert.sign(keys.privateKey);
        var serverCert = forge.pki.certificateToPem(cert);
        var serverKey = forge.pki.privateKeyToPem(keys.privateKey);

        var end = {};
        var errors = [];
        var alerts = [];
        end.client = forge.tls.createConnection({
          server: false,
          verify: function() {
            return true;
          },
          connected: function() {},
          tlsDataReady: function(c) {
            end.server.process(c.tlsData.getBytes());
          },
          dataReady: function() {},
          closed: function() {},
          error: function(c, error) {
            errors.push(error.message);
            alerts.push(error.alert.description);
          }
        });
        end.server = forge.tls.createConnection({
          server: true,
          getCertificate: function() {
            return serverCert;
          },
          getPrivateKey: function() {
            return serverKey;
          },
          connected: function() {},
          tlsDataReady: function(c) {
            end.client.process(c.tlsData.getBytes());
          },
          dataReady: function() {},
          closed: function() {},
          error: function() {}
        });

        end.client.handshake();
        ASSERT.deepEqual(errors, ['Could not encrypt the premaster secret ' +
          'with the server certificate\'s public key.']);
        ASSERT.deepEqual(alerts,
          [forge.tls.Alert.Description.bad_certificate]);
        ASSERT.equal(end.client.fail, true);
        ASSERT.equal(end.client.isConnected, false);
      });
    });

    describe('client without a session', function() {
      // see GHSA-j8rw-jp99-435v
      // warning close_notify alert
      var CLOSE_NOTIFY = forge.util.hexToBytes('15030100020100');
      // ServerHello with an empty body
      var SERVER_HELLO = forge.util.hexToBytes('160301000402000000');

      function createConnection(log) {
        return forge.tls.createConnection({
          server: false,
          verify: function() {
            return true;
          },
          tlsDataReady: function(c) {
            c.tlsData.getBytes();
          },
          dataReady: function(c) {
            c.data.getBytes();
          },
          closed: function() {
            log.closed++;
          },
          error: function(c, error) {
            log.errors.push(error.message);
          }
        });
      }

      it('should ignore a ServerHello before handshake()', function() {
        var log = {closed: 0, errors: []};
        var c = createConnection(log);
        c.process(SERVER_HELLO);
        ASSERT.deepEqual(log.errors, []);
      });

      it('should ignore a ServerHello after close_notify', function() {
        var log = {closed: 0, errors: []};
        var c = createConnection(log);
        c.handshake();
        c.process(CLOSE_NOTIFY);
        ASSERT.equal(log.closed, 1);
        c.process(SERVER_HELLO);
        ASSERT.deepEqual(log.errors, []);
      });

      it('should ignore a ServerHello after close()', function() {
        var log = {closed: 0, errors: []};
        var c = createConnection(log);
        c.handshake();
        c.close();
        ASSERT.equal(log.closed, 1);
        c.process(SERVER_HELLO);
        ASSERT.deepEqual(log.errors, []);
      });

      it('should handle a ServerHello after a new handshake()', function() {
        var log = {closed: 0, errors: []};
        var c = createConnection(log);
        c.handshake();
        c.close();
        c.handshake();
        c.process(SERVER_HELLO);
        ASSERT.equal(log.errors.length, 1);
        ASSERT.ok(/ServerHello/.test(log.errors[0]), log.errors[0]);
      });
    });

    describe('input after the connection ended', function() {
      // see GHSA-j6v4-636h-2898
      var FATAL_ALERT = forge.util.hexToBytes('15030100020228');
      var CLOSE_NOTIFY = forge.util.hexToBytes('15030100020100');
      // application data
      var RECORD = forge.util.hexToBytes('1703010100') +
        forge.util.fillString('x', 256);

      function _createConnection(server) {
        var c = forge.tls.createConnection({
          server: server,
          verify: function() {
            return true;
          },
          tlsDataReady: function(c) {
            c.tlsData.getBytes();
          },
          dataReady: function() {},
          closed: function() {},
          error: function(c, error) {
            c.errors.push(error.message);
          }
        });
        c.errors = [];
        if(!server) {
          c.handshake();
        }
        return c;
      }

      function _checkInput(c) {
        for(var i = 0; i < 100; ++i) {
          c.process(RECORD);
        }
        ASSERT.ok(c.input.length() <= RECORD.length, c.input.length());
      }

      [true, false].forEach(function(server) {
        var name = server ? 'server' : 'client';
        it('should not be kept by a ' + name + ' after an alert', function() {
          var c = _createConnection(server);
          c.process(FATAL_ALERT);
          _checkInput(c);
          ASSERT.deepEqual(c.errors, ['Handshake failure.']);
        });

        it('should not be kept by a ' + name + ' after an error', function() {
          var c = _createConnection(server);
          c.process(forge.util.fillString('x', 5));
          _checkInput(c);
          ASSERT.deepEqual(c.errors, ['Incompatible TLS version.']);
        });

        it('should not be kept by a ' + name + ' after close_notify',
        function() {
          var c = _createConnection(server);
          c.process(CLOSE_NOTIFY);
          _checkInput(c);
        });
      });

      it('should not affect a new handshake', function() {
        var c = _createConnection(false);
        c.process(CLOSE_NOTIFY);
        c.process(RECORD);
        c.handshake();
        // ServerHello with an empty body
        c.process(forge.util.hexToBytes('160301000402000000'));
        ASSERT.equal(c.errors.length, 1);
        ASSERT.ok(/ServerHello/.test(c.errors[0]), c.errors[0]);
      });

      it('should not affect a new handshake after a failure', function() {
        var c = _createConnection(false);
        c.process(FATAL_ALERT);
        c.process(RECORD);
        c.errors = [];
        c.handshake();
        c.process(forge.util.hexToBytes('160301000402000000'));
        ASSERT.equal(c.errors.length, 1);
        ASSERT.ok(/ServerHello/.test(c.errors[0]), c.errors[0]);
      });
    });

    describe('fatal alerts', function() {
      // see GHSA-7v6x-962f-pq9p and PoC in /tests/pocs/
      function createKeys() {
        var keys = forge.pki.rsa.generateKeyPair(512);
        var cert = forge.pki.createCertificate();
        cert.publicKey = keys.publicKey;
        cert.serialNumber = '01';
        cert.validity.notBefore = new Date();
        cert.validity.notAfter = new Date();
        cert.validity.notAfter.setFullYear(
          cert.validity.notBefore.getFullYear() + 1);
        cert.setSubject([{name: 'commonName', value: 'test'}]);
        cert.setIssuer([{name: 'commonName', value: 'test'}]);
        cert.sign(keys.privateKey);
        return {
          cert: forge.pki.certificateToPem(cert),
          key: forge.pki.privateKeyToPem(keys.privateKey)
        };
      }

      var serverKeys = createKeys();
      var clientKeys = createKeys();

      // splits data into the alert records and the other records
      function split(bytes) {
        var rval = {alerts: '', others: ''};
        for(var i = 0; i < bytes.length;) {
          var length = 5 + (bytes.charCodeAt(i + 3) << 8) +
            bytes.charCodeAt(i + 4);
          var record = bytes.substr(i, length);
          if(record.charCodeAt(0) === forge.tls.ContentType.alert) {
            rval.alerts += record;
          } else {
            rval.others += record;
          }
          i += length;
        }
        return rval;
      }

      // connects a client to a server that ignores alerts; the client's
      // tlsDataReady handler passes the server's reply to process()
      // options:
      //   trusted: true if the client trusts the server certificate
      //   verifyClient: verifyClient option of the server
      //   cache: session cache of the client
      //   close: true to close the client when it gets data
      //   throwOnAlert: true to throw when the client sends an alert
      function connect(options) {
        var log = {
          connected: 0,
          data: '',
          serverData: '',
          errors: [],
          serverErrors: [],
          // the fail flag of each side when it sends an alert
          fail: [],
          serverFail: []
        };
        var reply = '';

        var server = forge.tls.createConnection({
          server: true,
          caStore: [],
          verifyClient: options.verifyClient || false,
          getCertificate: function() {
            return serverKeys.cert;
          },
          getPrivateKey: function() {
            return serverKeys.key;
          },
          connected: function(c) {
            c.prepare('response');
          },
          tlsDataReady: function(c) {
            var bytes = c.tlsData.getBytes();
            if(split(bytes).alerts) {
              log.serverFail.push(c.fail);
            }
            reply += bytes;
          },
          dataReady: function(c) {
            log.serverData += c.data.getBytes();
          },
          closed: function() {},
          error: function(c, error) {
            log.serverErrors.push(error.message);
          }
        });

        var client = forge.tls.createConnection({
          server: false,
          caStore: options.trusted ? [serverKeys.cert] : [],
          sessionCache: options.cache || null,
          getCertificate: function() {
            return clientKeys.cert;
          },
          getPrivateKey: function() {
            return clientKeys.key;
          },
          connected: function(c) {
            log.connected++;
            c.prepare('request');
          },
          tlsDataReady: function(c) {
            var records = split(c.tlsData.getBytes());
            if(records.alerts) {
              log.fail.push(c.fail);
              if(options.throwOnAlert) {
                throw new Error('write failed');
              }
            }
            reply = '';
            if(records.others) {
              server.process(records.others);
            }
            c.process(reply);
          },
          dataReady: function(c) {
            log.data += c.data.getBytes();
            if(options.close) {
              c.close();
            }
          },
          closed: function() {},
          error: function(c, error) {
            log.errors.push(error.message);
          }
        });
        try {
          client.handshake();
        } catch(ex) {
          log.thrown = ex.message;
        }
        log.client = client;
        return log;
      }

      function checkRefused(log) {
        ASSERT.equal(log.connected, 0);
        ASSERT.equal(log.data, '');
        ASSERT.equal(log.serverData, '');
        ASSERT.deepEqual(log.errors, ['Certificate is not trusted.']);
        ASSERT.deepEqual(log.fail, [true]);
      }

      it('should connect when replies are processed synchronously',
        function() {
          var log = connect({trusted: true});
          ASSERT.equal(log.connected, 1);
          ASSERT.equal(log.data, 'response');
          ASSERT.equal(log.serverData, 'request');
          ASSERT.deepEqual(log.errors, []);
        });

      it('should not continue after refusing a server', function() {
        checkRefused(connect({trusted: false}));
      });

      it('should not cache the session of a refused server', function() {
        var cache = forge.tls.createSessionCache();
        connect({trusted: true, close: true, cache: cache});
        ASSERT.equal(cache.order.length, 1);

        cache = forge.tls.createSessionCache();
        checkRefused(connect({trusted: false, close: true, cache: cache}));
        ASSERT.equal(cache.order.length, 0);
      });

      it('should fail before sending an alert as server', function() {
        var log = connect({trusted: true, verifyClient: true});
        ASSERT.deepEqual(log.serverErrors, ['Certificate is not trusted.']);
        ASSERT.deepEqual(log.serverFail, [true]);
        ASSERT.equal(log.serverData, '');
      });

      it('should fail if sending the alert throws', function() {
        var log = connect({trusted: false, throwOnAlert: true});
        ASSERT.equal(log.thrown, 'write failed');
        checkRefused(log);
        ASSERT.equal(log.client.fail, true);
      });
    });

    describe('session cache', function() {
      // see GHSA-7748-3pxh-4r6r and PoC in /tests/pocs/
      // warning close_notify alert
      var CLOSE_NOTIFY = forge.util.hexToBytes('15030100020100');

      var keys = forge.pki.rsa.generateKeyPair(512);
      var cert = forge.pki.createCertificate();
      cert.publicKey = keys.publicKey;
      cert.serialNumber = '01';
      cert.validity.notBefore = new Date();
      cert.validity.notAfter = new Date();
      cert.validity.notAfter.setFullYear(
        cert.validity.notBefore.getFullYear() + 1);
      cert.setSubject([{name: 'commonName', value: 'server'}]);
      cert.setIssuer([{name: 'commonName', value: 'server'}]);
      cert.sign(keys.privateKey);
      var serverCert = forge.pki.certificateToPem(cert);
      var serverKey = forge.pki.privateKeyToPem(keys.privateKey);

      function createClient(cache, log, send) {
        return forge.tls.createConnection({
          server: false,
          sessionCache: cache,
          virtualHost: 'server',
          verify: function() {
            return true;
          },
          connected: function() {
            log.connected++;
          },
          tlsDataReady: function(c) {
            send(c.tlsData.getBytes());
          },
          dataReady: function(c) {
            c.data.getBytes();
          },
          closed: function() {},
          error: function(c, error) {
            log.errors.push(error.message);
          }
        });
      }

      function createServer(cache, log, send) {
        return forge.tls.createConnection({
          server: true,
          sessionCache: cache,
          getCertificate: function() {
            return serverCert;
          },
          getPrivateKey: function() {
            return serverKey;
          },
          connected: function() {},
          tlsDataReady: function(c) {
            send(c.tlsData.getBytes());
          },
          dataReady: function(c) {
            c.data.getBytes();
          },
          closed: function() {},
          error: function(c, error) {
            log.errors.push(error.message);
          }
        });
      }

      // a ClientHello with an empty session ID
      var clientHello;
      createClient(null, {connected: 0, errors: []}, function(bytes) {
        clientHello = bytes;
      }).handshake();

      it('should resume a session after a completed handshake', function() {
        var log = {connected: 0, errors: [], resuming: []};
        var clientCache = forge.tls.createSessionCache();
        var serverCache = forge.tls.createSessionCache();
        for(var i = 0; i < 2; ++i) {
          var end = {};
          end.client = createClient(clientCache, log, function(bytes) {
            end.server.process(bytes);
          });
          end.server = createServer(serverCache, log, function(bytes) {
            end.client.process(bytes);
          });
          end.client.handshake();
          log.resuming.push(end.client.session.resuming);
          end.client.close();
          end.server.close();
        }
        ASSERT.deepEqual(log.errors, []);
        ASSERT.equal(log.connected, 2);
        ASSERT.deepEqual(log.resuming, [false, true]);
      });

      it('should not accept a replay of a resumed session', function() {
        // see GHSA-77vm-jqgc-x9wh and PoC in /tests/pocs/
        var clientCache = forge.tls.createSessionCache();
        var serverCache = forge.tls.createSessionCache();

        // a server that logs what it receives and its ServerHello random
        function createLoggedServer(log, send) {
          var server = createServer(serverCache, log, function(bytes) {
            // 5 byte record header, 4 byte message header, 2 byte version
            log.random = log.random || bytes.substr(11, 32);
            send(bytes);
          });
          server.connected = function() {
            log.connected++;
          };
          server.dataReady = function(c) {
            log.data += c.data.getBytes();
          };
          return server;
        }

        var logs = [];
        var sent;
        for(var i = 0; i < 2; ++i) {
          sent = [];
          var log = {connected: 0, errors: [], data: '', random: null};
          logs.push(log);
          var end = {};
          end.client = createClient(clientCache, {connected: 0, errors: []},
            function(bytes) {
              sent.push(bytes);
              end.server.process(bytes);
            });
          end.server = createLoggedServer(log, function(bytes) {
            end.client.process(bytes);
          });
          end.client.handshake();
          ASSERT.equal(end.server.session.resuming, i === 1);
          end.client.prepare('request');
          end.client.close();
          end.server.close();
          ASSERT.deepEqual(log.errors, []);
          ASSERT.equal(log.connected, 1);
          ASSERT.equal(log.data, 'request');
        }
        ASSERT.notEqual(logs[0].random, logs[1].random);

        // send the bytes of the resumed connection again
        var replay = {connected: 0, errors: [], data: '', random: null};
        var server = createLoggedServer(replay, function() {});
        sent.forEach(function(bytes) {
          server.process(bytes);
        });
        ASSERT.notEqual(replay.random, logs[1].random);
        ASSERT.equal(replay.connected, 0);
        ASSERT.equal(replay.data, '');
        ASSERT.equal(replay.errors[0],
          'Could not decrypt record or bad MAC.');
      });

      it('should not resume a session for an empty session ID', function() {
        var log = {connected: 0, errors: [], resuming: []};
        var serverCache = forge.tls.createSessionCache();
        // the first client caches a session, the second offers none
        var clientCaches = [forge.tls.createSessionCache(), null];
        for(var i = 0; i < 2; ++i) {
          var end = {};
          end.client = createClient(clientCaches[i], log, function(bytes) {
            end.server.process(bytes);
          });
          end.server = createServer(serverCache, log, function(bytes) {
            end.client.process(bytes);
          });
          end.client.handshake();
          log.resuming.push(
            end.server.session ? end.server.session.resuming : null);
          end.client.close();
          end.server.close();
        }
        ASSERT.deepEqual(log.errors, []);
        ASSERT.equal(log.connected, 2);
        ASSERT.deepEqual(log.resuming, [false, false]);
        ASSERT.equal(serverCache.order.length, 2);
      });

      it('should not cache a server session closed during the handshake',
        function() {
          var log = {errors: []};
          var cache = forge.tls.createSessionCache();
          var server = createServer(cache, log, function() {});
          server.process(clientHello);
          server.process(CLOSE_NOTIFY);
          ASSERT.equal(cache.order.length, 0);
          server = createServer(cache, log, function() {});
          server.process(clientHello);
          server.close();
          ASSERT.equal(cache.order.length, 0);
          // a new ClientHello starts a full handshake
          createServer(cache, log, function() {}).process(clientHello);
          ASSERT.deepEqual(log.errors, []);
        });

      it('should start a new handshake after close_notify on a server',
        function() {
          var log = {errors: []};
          var server = createServer({}, log, function() {});
          server.process(clientHello);
          server.process(CLOSE_NOTIFY);
          server.process(clientHello);
          ASSERT.deepEqual(log.errors, []);
          ASSERT.equal(server.session.resuming, false);
        });

      it('should not cache a client session closed during the handshake',
        function() {
          var log = {connected: 0, errors: []};
          var cache = forge.tls.createSessionCache();
          var client = createClient(cache, log, function() {});
          client.handshake();
          client.process(CLOSE_NOTIFY);
          ASSERT.equal(cache.order.length, 0);
          client.handshake();
          ASSERT.deepEqual(log.errors, []);
        });

      describe('cipher suites', function() {
        var AES_128 = forge.tls.CipherSuites.TLS_RSA_WITH_AES_128_CBC_SHA;
        var AES_256 = forge.tls.CipherSuites.TLS_RSA_WITH_AES_256_CBC_SHA;
        var clientCache;
        var serverCache;

        beforeEach(function() {
          clientCache = forge.tls.createSessionCache();
          serverCache = forge.tls.createSessionCache();
        });

        // changeHello optionally changes the bytes of the ServerHello
        function _connect(clientSuites, serverSuites, changeHello) {
          var log = {connected: 0, errors: []};
          var end = {};
          end.client = createClient(clientCache, log, function(bytes) {
            end.server.process(bytes);
          });
          end.server = createServer(serverCache, log, function(bytes) {
            if(changeHello) {
              bytes = changeHello(bytes);
              changeHello = null;
            }
            end.client.process(bytes);
          });
          end.client.cipherSuites = clientSuites;
          end.server.cipherSuites = serverSuites;
          end.client.connected = end.server.connected = function(c) {
            log.connected++;
            log.suite = c.session.cipherSuite.name;
            log.resuming = c.session.resuming;
          };
          end.client.handshake();
          end.client.close();
          end.server.close();
          return log;
        }

        // sets the cipher suite after 5 byte record header, 4 byte message
        // header, 2 byte version, 32 byte random and 33 byte session ID
        function _setSuite(suite) {
          return function(bytes) {
            return bytes.substr(0, 76) +
              String.fromCharCode(suite.id[0], suite.id[1]) + bytes.substr(78);
          };
        }

        // both ends log their errors
        function _checkRefused(log, message) {
          ASSERT.equal(log.connected, 0);
          ASSERT.ok(log.errors.indexOf(message) !== -1, log.errors.join());
        }

        it('should only use a cipher suite of the server', function() {
          var log = _connect([AES_128, AES_256], [AES_256]);
          ASSERT.deepEqual(log.errors, []);
          ASSERT.equal(log.connected, 2);
          ASSERT.equal(log.suite, AES_256.name);
          // the client's preference is used
          log = _connect([AES_128, AES_256], [AES_256, AES_128]);
          ASSERT.equal(log.connected, 2);
        });

        it('should refuse clients without a common suite', function() {
          var log = _connect([AES_128], [AES_256]);
          _checkRefused(log, 'No cipher suites in common.');
        });

        it('should refuse a cipher suite that was not offered', function() {
          var log = _connect(
            [AES_256], [AES_128, AES_256], _setSuite(AES_128));
          _checkRefused(log, 'No cipher suites in common.');
        });

        it('should resume a session with its cipher suite', function() {
          var log = _connect([AES_256], [AES_128, AES_256]);
          ASSERT.equal(log.resuming, false);
          // the client prefers another one now
          log = _connect([AES_128, AES_256], [AES_128, AES_256]);
          ASSERT.deepEqual(log.errors, []);
          ASSERT.equal(log.connected, 2);
          ASSERT.equal(log.resuming, true);
          ASSERT.equal(log.suite, AES_256.name);
        });

        it('should not resume with another cipher suite', function() {
          _connect([AES_256], [AES_128, AES_256]);
          // the client does not offer the cipher suite of the session
          var log = _connect([AES_128], [AES_128, AES_256]);
          ASSERT.deepEqual(log.errors, []);
          ASSERT.equal(log.connected, 2);
          ASSERT.equal(log.resuming, false);
          ASSERT.equal(log.suite, AES_128.name);
        });

        it('should not resume with a suite the server refuses', function() {
          _connect([AES_128], [AES_128, AES_256]);
          var log = _connect([AES_128, AES_256], [AES_256]);
          ASSERT.deepEqual(log.errors, []);
          ASSERT.equal(log.connected, 2);
          ASSERT.equal(log.resuming, false);
          ASSERT.equal(log.suite, AES_256.name);
        });

        it('should refuse to resume with a changed suite', function() {
          _connect([AES_128, AES_256], [AES_128, AES_256]);
          var log = _connect(
            [AES_128, AES_256], [AES_128, AES_256], _setSuite(AES_256));
          _checkRefused(log, 'Invalid cipher suite for a resumed session.');
        });

        it('should resume a session without a cipher suite', function() {
          // cached by an older version
          _connect([AES_128], [AES_128]);
          delete clientCache.cache[clientCache.order[0]].cipherSuite;
          delete serverCache.cache[serverCache.order[0]].cipherSuite;
          var log = _connect([AES_128], [AES_128]);
          ASSERT.deepEqual(log.errors, []);
          ASSERT.equal(log.resuming, true);
        });
      });

      it('should not send a heartbeat request without keys', function() {
        var log = {connected: 0, errors: []};
        var sent = '';
        var end = {};
        end.client = createClient(null, log, function(bytes) {
          sent += bytes;
          end.server.process(bytes);
        });
        end.server = createServer(null, log, function(bytes) {
          if(log.connected === 0) {
            // during the handshake
            ASSERT.equal(
              end.client.prepareHeartbeatRequest('payload'), false);
          }
          end.client.process(bytes);
        });
        ASSERT.equal(end.client.prepareHeartbeatRequest('payload'), false);
        ASSERT.equal(sent, '');
        end.client.handshake();
        ASSERT.equal(log.connected, 1);
        ASSERT.notEqual(end.client.prepareHeartbeatRequest('payload'), false);
        end.client.close();
        ASSERT.equal(end.client.prepareHeartbeatRequest('payload'), false);
        ASSERT.equal(sent.indexOf('payload'), -1);
      });

      it('should check the length of the premaster secret', function() {
        var getBytes = forge.random.getBytes;
        function _connect(length) {
          var log = {connected: 0, errors: []};
          var end = {};
          end.client = createClient(null, log, function(bytes) {
            end.server.process(bytes);
          });
          end.server = createServer(null, log, function(bytes) {
            end.client.process(bytes);
          });
          // the client adds 46 random bytes to the 2 byte version
          forge.random.getBytes = function(count, callback) {
            return getBytes.call(
              forge.random, count === 46 ? length - 2 : count, callback);
          };
          try {
            end.client.handshake();
          } finally {
            forge.random.getBytes = getBytes;
          }
          return log;
        }
        ASSERT.deepEqual(_connect(48), {connected: 1, errors: []});
        [2, 47, 49].forEach(function(length) {
          var log = _connect(length);
          ASSERT.equal(log.connected, 0);
          // the same error as for a wrong premaster secret
          ASSERT.ok(log.errors.indexOf(
            'Could not decrypt record or bad MAC.') !== -1);
        });
      });

      it('should use the sessions of a given cache', function() {
        var sessions = {aa: {id: 1}, bb: {id: 2}, cc: {id: 3}};
        var cache = forge.tls.createSessionCache(sessions);
        ASSERT.deepEqual(cache.order, ['aa', 'bb', 'cc']);
        ASSERT.deepEqual(Object.keys(sessions), ['aa', 'bb', 'cc']);
        ASSERT.equal(cache.getSession('\xbb').id, 2);
      });

      it('should limit a given cache to its capacity', function() {
        var sessions = {aa: {id: 1}, bb: {id: 2}, cc: {id: 3}};
        var cache = forge.tls.createSessionCache(sessions, 2);
        ASSERT.deepEqual(Object.keys(sessions), ['aa', 'bb']);
        ['\xdd', '\xee', '\xff'].forEach(function(id) {
          cache.setSession(id, {id: id});
          ASSERT.equal(cache.order.length, 2);
          ASSERT.equal(Object.keys(sessions).length, 2);
        });
        ASSERT.deepEqual(cache.order, ['ee', 'ff']);
      });
    });

    describe('session resumption checks', function() {
      // see GHSA-wh4r-fjr5-fj52, GHSA-w9q8-q27m-pgqx and PoC in
      // /tests/pocs/
      function _createKeys(name) {
        var keys = forge.pki.rsa.generateKeyPair(512);
        var cert = forge.pki.createCertificate();
        cert.publicKey = keys.publicKey;
        cert.serialNumber = '01';
        cert.validity.notBefore = new Date();
        cert.validity.notAfter = new Date();
        cert.validity.notAfter.setFullYear(
          cert.validity.notBefore.getFullYear() + 1);
        cert.setSubject([{name: 'commonName', value: name}]);
        cert.setIssuer([{name: 'commonName', value: name}]);
        cert.sign(keys.privateKey);
        return {
          cert: forge.pki.certificateToPem(cert),
          key: forge.pki.privateKeyToPem(keys.privateKey)
        };
      }

      var serverKeys = _createKeys('server');
      var clientKeys = _createKeys('client');
      var cache;
      var serverCache;

      beforeEach(function() {
        cache = forge.tls.createSessionCache();
        serverCache = forge.tls.createSessionCache();
      });

      // makes a connection and closes it
      // options:
      //   virtualHost: virtualHost option of the client
      //   sessionId: session ID to pass to handshake()
      //   verifyClient: verifyClient option of the server
      //   noClientCertificate: true if the client has no certificate
      //   clientCertificate: another certificate to use for the client
      //   getSignature: getSignature option of the client
      //   connected: called when the client is connected
      //   beforeClose: called before the connections are closed
      function _connect(options) {
        var log = {verified: 0, connected: 0, errors: []};
        var end = {};
        end.client = forge.tls.createConnection({
          server: false,
          caStore: [serverKeys.cert],
          sessionCache: cache,
          virtualHost: options.virtualHost,
          verify: function(c, verified) {
            log.verified++;
            return verified;
          },
          getCertificate: function() {
            return options.noClientCertificate ? null :
              (options.clientCertificate || clientKeys.cert);
          },
          getPrivateKey: function() {
            return clientKeys.key;
          },
          getSignature: options.getSignature,
          connected: function(c) {
            log.connected++;
            if(options.connected) {
              options.connected(c);
            }
          },
          tlsDataReady: function(c) {
            end.server.process(c.tlsData.getBytes());
          },
          dataReady: function() {},
          closed: function() {},
          error: function(c, error) {
            log.errors.push(error.message);
          }
        });
        end.server = forge.tls.createConnection({
          server: true,
          caStore: [clientKeys.cert],
          sessionCache: serverCache,
          verifyClient: options.verifyClient,
          getCertificate: function() {
            return serverKeys.cert;
          },
          getPrivateKey: function() {
            return serverKeys.key;
          },
          connected: function(c) {
            log.connected++;
            log.peer = c.peerCertificate;
          },
          tlsDataReady: function(c) {
            end.client.process(c.tlsData.getBytes());
          },
          dataReady: function() {},
          closed: function() {},
          error: function(c, error) {
            log.errors.push(error.message);
          }
        });
        end.client.handshake(options.sessionId);
        log.resumed = log.connected === 2 && end.client.session.resuming;
        log.sessionId = end.client.session && end.client.session.id;
        if(options.beforeClose) {
          options.beforeClose(end);
        }
        end.client.close();
        end.server.close();
        return log;
      }

      function _checkResumed(log, resumed) {
        ASSERT.deepEqual(log.errors, []);
        ASSERT.equal(log.connected, 2);
        ASSERT.equal(log.resumed, resumed);
        // the certificate is verified in every full handshake
        ASSERT.equal(log.verified, resumed ? 0 : 1);
      }

      it('should only resume a session with the same host', function() {
        _checkResumed(_connect({virtualHost: 'a.test'}), false);
        _checkResumed(_connect({virtualHost: 'b.test'}), false);
        ASSERT.equal(cache.order.length, 2);
        // finds the session of each host
        _checkResumed(_connect({virtualHost: 'b.test'}), true);
        _checkResumed(_connect({virtualHost: 'a.test'}), true);
        _checkResumed(_connect({virtualHost: 'a.test'}), true);
        ASSERT.equal(cache.order.length, 2);
      });

      it('should check the host of a session given by its ID', function() {
        var id = _connect({virtualHost: 'a.test'}).sessionId;
        _checkResumed(
          _connect({virtualHost: 'b.test', sessionId: id}), false);
        _checkResumed(_connect({sessionId: id}), false);
        _checkResumed(_connect({virtualHost: 'a.test', sessionId: id}), true);
      });

      it('should only resume without a host by session ID', function() {
        var log = _connect({});
        _checkResumed(log, false);
        _checkResumed(_connect({}), false);
        _checkResumed(_connect({sessionId: log.sessionId}), true);
      });

      it('should not resume a session without a known host', function() {
        _connect({virtualHost: 'a.test'});
        delete cache.cache[cache.order[0]].virtualHost;
        _checkResumed(_connect({virtualHost: 'a.test'}), false);
      });

      it('should require a client certificate to resume', function() {
        [false, 'optional'].forEach(function(verifyClient) {
          // a server that does not require a client certificate
          var log = _connect({
            virtualHost: 'a.test', verifyClient: verifyClient,
            noClientCertificate: true
          });
          _checkResumed(log, false);
          // one that does, with the same session cache
          log = _connect({
            virtualHost: 'a.test', verifyClient: true,
            noClientCertificate: true
          });
          ASSERT.ok(
            log.errors.indexOf('No client certificate provided.') !== -1);
          ASSERT.equal(log.connected, 0);
          cache = forge.tls.createSessionCache();
          serverCache = forge.tls.createSessionCache();
        });
      });

      it('should resume sessions with a client certificate', function() {
        var options = {virtualHost: 'a.test', verifyClient: true};
        var log = _connect(options);
        _checkResumed(log, false);
        ASSERT.ok(log.peer);
        // more than once
        _checkResumed(_connect(options), true);
        _checkResumed(_connect(options), true);
      });

      it('should ask for a client certificate instead of resuming',
        function() {
          var options = {virtualHost: 'a.test'};
          _checkResumed(_connect(options), false);
          options.verifyClient = true;
          var log = _connect(options);
          _checkResumed(log, false);
          ASSERT.ok(log.peer);
        });

      it('should only resume a session for the same server name', function() {
        // the ID of a session for a.test, sent by a client for another host
        var options = {virtualHost: 'a.test', verifyClient: true};
        var id = _connect(options).sessionId;
        ['b.test', undefined].forEach(function(virtualHost) {
          var clientCache = cache;
          cache = forge.tls.createSessionCache();
          var session = clientCache.cache[clientCache.order[0]];
          cache.setSession(id, {
            id: id, version: session.version, sp: session.sp,
            virtualHost: virtualHost || null
          });
          var log = _connect({
            virtualHost: virtualHost, sessionId: id, verifyClient: true
          });
          _checkResumed(log, false);
          ASSERT.ok(log.peer);
          cache = clientCache;
        });
        // still in the cache of the server for the right host
        _checkResumed(_connect(options), true);
      });

      it('should not return the ID of a session it does not have', function() {
        var id = _connect({virtualHost: 'a.test'}).sessionId;
        // no session cache, and one that returns undefined
        [null, {
          order: [], capacity: 1, cache: {},
          getSession: function() {},
          setSession: function() {}
        }].forEach(function(newCache) {
          serverCache = newCache;
          _checkResumed(
            _connect({virtualHost: 'a.test', sessionId: id}), false);
        });
      });

      it('should not send data without encryption', function() {
        var log = {sent: '', errors: []};
        var options = {
          verify: function() {},
          connected: function() {},
          tlsDataReady: function(c) {
            log.sent += c.tlsData.getBytes();
          },
          dataReady: function() {},
          closed: function() {},
          error: function(c, error) {
            log.errors.push(error.message);
          }
        };
        function _checkRefused(c) {
          log.sent = '';
          ASSERT.strictEqual(c.prepare('secret'), false);
          ASSERT.equal(log.sent, '');
        }
        var c = forge.tls.createConnection(options);
        _checkRefused(c);
        c.handshake();
        _checkRefused(c);
        c.close();
        _checkRefused(c);
        ASSERT.deepEqual(log.errors, []);
      });

      it('should not send data after the peer closed', function() {
        var log = _connect({virtualHost: 'a.test', beforeClose: function(end) {
          // while connected
          ASSERT.notStrictEqual(end.server.prepare('data'), false);
          end.client.close();
          ASSERT.equal(end.server.open, false);
          ASSERT.strictEqual(end.server.prepare('secret'), false);
        }});
        ASSERT.deepEqual(log.errors, []);
      });

      it('should not connect after the peer closed', function() {
        // the client closes while the server sends its Finished message
        var log = _connect({virtualHost: 'a.test', connected: function(c) {
          c.close();
        }, beforeClose: function(end) {
          ASSERT.equal(end.server.open, false);
          ASSERT.equal(end.server.isConnected, false);
        }});
        ASSERT.equal(log.connected, 1);
        ASSERT.deepEqual(log.errors, []);
      });

      it('should ignore a signature after the connection closed', function() {
        var sign;
        var log = _connect({
          virtualHost: 'a.test',
          verifyClient: true,
          getSignature: function(c, bytes, callback) {
            sign = callback.bind(null, c, 'signature');
          }
        });
        ASSERT.equal(log.connected, 0);
        // the connection is closed now
        sign();
        ASSERT.deepEqual(log.errors, []);
      });

      it('should report a client certificate error once', function() {
        var log = _connect({
          virtualHost: 'a.test', verifyClient: true, clientCertificate: 'junk'
        });
        ASSERT.equal(log.connected, 0);
        ASSERT.equal(log.errors.filter(function(message) {
          return /premaster secret/.test(message);
        }).length, 0);
        ASSERT.equal(log.errors.filter(function(message) {
          return message === 'Could not send certificate list.';
        }).length, 1);
      });

      it('should not use sessions of a client as a server', function() {
        // a server that this client connected to knows the session
        _connect({virtualHost: 'a.test'});
        var client = cache;
        cache = serverCache;
        serverCache = client;
        cache.cache[cache.order[0]].virtualHost = 'a.test';
        var log = _connect({virtualHost: 'a.test', verifyClient: true});
        _checkResumed(log, false);
        ASSERT.ok(log.peer);
      });
    });

    // see PR #1184
    describe('wrapped sockets', function() {
      // creates a socket with a log of its events; its close() calls closed()
      // like the ones of forge.net
      function _create(log) {
        var socket = {id: 1};
        ['connected', 'closed', 'data', 'error'].forEach(function(name) {
          socket[name] = function() {
            log.push(name);
          };
        });
        socket.send = function() {
          return true;
        };
        socket.close = function() {
          socket.closed({id: 1, type: 'close', bytesAvailable: 0});
        };
        return socket;
      }

      it('should call closed once if the server closes', function() {
        var log = [];
        var socket = _create(log);
        forge.tls.wrapSocket({socket: socket});
        socket.connected({id: 1, type: 'connect'});
        socket.closed({id: 1, type: 'close'});
        ASSERT.deepEqual(log, ['error', 'closed']);
        // another connection
        socket.connected({id: 1, type: 'connect'});
        socket.closed({id: 1, type: 'close'});
        ASSERT.deepEqual(log, ['error', 'closed', 'error', 'closed']);
      });

      it('should call closed once if the client closes', function() {
        var log = [];
        var socket = _create(log);
        var tlsSocket = forge.tls.wrapSocket({socket: socket});
        socket.connected({id: 1, type: 'connect'});
        tlsSocket.close();
        ASSERT.deepEqual(log, ['closed']);
      });

      it('should call closed for each failed connection', function() {
        var log = [];
        var socket = _create(log);
        forge.tls.wrapSocket({socket: socket});
        socket.closed({id: 1, type: 'close'});
        socket.closed({id: 1, type: 'close'});
        ASSERT.deepEqual(log, ['closed', 'closed']);
      });
    });

    describe('split handshake messages', function() {
      // one record for each part of a message
      function _split(bytes, size, encrypted) {
        var input = forge.util.createBuffer(bytes);
        var output = forge.util.createBuffer();
        while(!input.isEmpty()) {
          var type = input.getByte();
          var version = input.getBytes(2);
          var fragment = input.getBytes(input.getInt16());
          // the Finished message after ChangeCipherSpec is encrypted
          encrypted.now = encrypted.now || type === 20;
          var length = type === 22 && !encrypted.now ? size : fragment.length;
          for(var i = 0; i < fragment.length; i += length) {
            _putRecord(output, type, version, fragment.substr(i, length));
          }
        }
        return output.getBytes();
      }

      function _putRecord(output, type, version, fragment) {
        output.putByte(type);
        output.putBytes(version);
        output.putInt16(fragment.length);
        output.putBytes(fragment);
      }

      function _createKeys(commentLength) {
        var keys = forge.pki.rsa.generateKeyPair(512);
        var cert = forge.pki.createCertificate();
        cert.publicKey = keys.publicKey;
        cert.serialNumber = '01';
        cert.validity.notAfter.setFullYear(
          cert.validity.notBefore.getFullYear() + 1);
        cert.setSubject([{name: 'commonName', value: 'a.test'}]);
        cert.setIssuer([{name: 'commonName', value: 'a.test'}]);
        cert.setExtensions([{
          id: '1.2.3.4', value: new Array(commentLength + 1).join('x')
        }]);
        cert.sign(keys.privateKey);
        return {
          cert: forge.pki.certificateToPem(cert),
          key: forge.pki.privateKeyToPem(keys.privateKey)
        };
      }

      // connects and sends a message, options.client and options.server can
      // replace the options of a connection
      function _connect(options) {
        var log = {connected: 0, data: '', errors: []};
        var end = {};
        function _create(server, other) {
          var encrypted = {now: false};
          var config = {
            server: server,
            verifyClient: true,
            verify: function() {
              return true;
            },
            connected: function() {
              log.connected++;
            },
            getCertificate: function() {
              return options.keys.cert;
            },
            getPrivateKey: function() {
              return options.keys.key;
            },
            tlsDataReady: function(c) {
              var bytes = c.tlsData.getBytes();
              end[other].process(options.size ?
                _split(bytes, options.size, encrypted) : bytes);
            },
            dataReady: function(c) {
              log.data += c.data.getBytes();
            },
            closed: function() {},
            error: function(c, error) {
              log.errors.push(
                (server ? 'server: ' : 'client: ') + error.message);
            }
          };
          var changes = options[server ? 'server' : 'client'] || {};
          for(var name in changes) {
            config[name] = changes[name];
          }
          return forge.tls.createConnection(config);
        }
        end.client = _create(false, 'server');
        end.server = _create(true, 'client');
        end.client.handshake();
        if(log.connected === 2) {
          end.client.prepare('ping');
        }
        return log;
      }

      var keys = _createKeys(1);

      it('should read messages split over several records', function() {
        [1, 3, 4, 5, 50, 300].forEach(function(size) {
          ASSERT.deepEqual(
            _connect({keys: keys, size: size}),
            {connected: 2, data: 'ping', errors: []}, 'size: ' + size);
        });
      });

      it('should read certificates longer than one record', function() {
        ASSERT.deepEqual(
          _connect({keys: _createKeys(40000)}),
          {connected: 2, data: 'ping', errors: []});
      });

      function _createServer(errors) {
        return forge.tls.createConnection({
          server: true,
          tlsDataReady: function(c) {
            c.tlsData.clear();
          },
          connected: function() {},
          dataReady: function() {},
          closed: function() {},
          error: function(c, error) {
            errors.push(error.message);
          }
        });
      }

      function _record(fragment) {
        var record = forge.util.createBuffer();
        _putRecord(record, 22, '\x03\x02', fragment);
        return record.getBytes();
      }

      it('should limit the length of a message', function() {
        // 128 KiB including the type and length
        var errors = [];
        _createServer(errors).process(_record('\x01\x01\xff\xfc'));
        ASSERT.deepEqual(errors, []);
        _createServer(errors).process(_record('\x01\x01\xff\xfd'));
        ASSERT.deepEqual(errors, ['Handshake message is too long.']);
      });

      it('should not keep a message for a client that is closed', function() {
        var client = forge.tls.createConnection({
          server: false,
          tlsDataReady: function() {},
          connected: function() {},
          dataReady: function() {},
          closed: function() {},
          error: function() {}
        });
        client.process(_record('\x02\x00'));
        ASSERT.equal(client.fragmented, null);
      });

      it('should have one error if there is no valid private key', function() {
        [null, undefined, 'x', keys.cert].forEach(function(key) {
          function getPrivateKey() {
            return key;
          }
          var log = _connect({keys: keys, server: {
            getPrivateKey: getPrivateKey
          }});
          ASSERT.deepEqual(log.errors.sort(), [
            'client: Internal error.', 'server: Could not get private key.']);
          log = _connect({keys: keys, client: {getPrivateKey: getPrivateKey}});
          ASSERT.deepEqual(log.errors.sort(), [
            'client: Could not get private key.', 'server: Internal error.']);
        });
      });
    });
  });
})();
