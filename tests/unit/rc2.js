var ASSERT = require('assert');
var RC2 = require('../../lib/rc2');
var UTIL = require('../../lib/util');

(function() {
  describe('rc2', function() {
    it('should expand a 128-bit key', function() {
      var key = UTIL.hexToBytes('88bca90e90875a7f0f79c384627bafb2');
      var expect = '71ab26462f0b9333609d4476e48ab72438c2194b70a47085d84b6af1dc72119023b94fe80aee2b6b45f27f923d9be1570da3ce8b16ad7f78db166ffbc28a836a4392cf0b748085dae4b69bdc2a4679cdfc09d84317016987e0c5b765c91dc612b1f44d7921b3e2c46447508bd2ac02e119e0f42a89c719675da320cf3e8958cd';
      ASSERT.equal(RC2.expandKey(key).toHex(), expect);
    });

    it('should expand a 40-bit key', function() {
      var key = UTIL.hexToBytes('88bca90e90');
      var expect = 'af136d2243b94a0878d7a604f8d6d9fd64a698fd6ebc613e641f0d1612055ef6cb55966db8f32bfd9246dae99880be8a91433adf54ea546d9daad62db7a55f6c7790aa87ba67de0e9ea9128dfc7ccdddd7c47c33d2bb7f823729977f083b5dc1f5bb09000b98e12cdaaf22f80dcc88c37d2c2fd80402f8a30a9e41d356669471';
      ASSERT.equal(RC2.expandKey(key, 40).toHex(), expect);
    });

    it('should rc2-ecb encrypt zeros', function() {
      var key = UTIL.hexToBytes('88bca90e90875a7f0f79c384627bafb2');
      var input = new UTIL.createBuffer().fillWithByte(0, 8);
      var cipher = RC2.startEncrypting(key, null, null);
      cipher.update(input);
      cipher.finish();
      ASSERT.equal(cipher.output.toHex(), '2269552ab0f85ca6e35b3b2ce4e02191');
    });

    it('should rc2-ecb encrypt: vegan', function() {
      var key = UTIL.hexToBytes('88bca90e90875a7f0f79c384627bafb2');
      var input = new UTIL.createBuffer('vegan');
      var cipher = RC2.startEncrypting(key, null, null);
      cipher.update(input);
      cipher.finish();
      ASSERT.equal(cipher.output.toHex(), '2194adaf4d517e3a');
    });

    it('should rc2-ecb decrypt: 2194adaf4d517e3a', function() {
      var key = UTIL.hexToBytes('88bca90e90875a7f0f79c384627bafb2');
      var input = new UTIL.createBuffer(UTIL.hexToBytes('2194adaf4d517e3a'));
      var cipher = RC2.startDecrypting(key, null, null);
      cipher.update(input);
      cipher.finish();
      ASSERT.equal(cipher.output.getBytes(), 'vegan');
    });

    it('should rc2-cbc encrypt: revolution', function() {
      var key = UTIL.hexToBytes('88bca90e90875a7f0f79c384627bafb2');
      var iv = new UTIL.createBuffer(UTIL.hexToBytes('0123456789abcdef'));
      var input = new UTIL.createBuffer('revolution');
      var cipher = RC2.startEncrypting(key, iv, null);
      cipher.update(input);
      cipher.finish();
      ASSERT.equal(cipher.output.toHex(), '50cfd16e0fd7f20b17a622eb2a469b7e');
    });

    it('should rc2-cbc decrypt: 50cfd16e0fd7f20b17a622eb2a469b7e', function() {
      var key = UTIL.hexToBytes('88bca90e90875a7f0f79c384627bafb2');
      var iv = new UTIL.createBuffer(UTIL.hexToBytes('0123456789abcdef'));
      var input = new UTIL.createBuffer(
        UTIL.hexToBytes('50cfd16e0fd7f20b17a622eb2a469b7e'));
      var cipher = RC2.startDecrypting(key, iv, null);
      cipher.update(input);
      cipher.finish();
      ASSERT.equal(cipher.output, 'revolution');
    });

    it('should rc2-cbc encrypt w/binary string iv: revolution', function() {
      var key = UTIL.hexToBytes('88bca90e90875a7f0f79c384627bafb2');
      var iv = UTIL.hexToBytes('0123456789abcdef');
      var input = new UTIL.createBuffer('revolution');
      var cipher = RC2.startEncrypting(key, iv, null);
      cipher.update(input);
      cipher.finish();
      ASSERT.equal(cipher.output.toHex(), '50cfd16e0fd7f20b17a622eb2a469b7e');
    });

    it('should rc2-cbc decrypt w/binary string iv: 50cfd16e0fd7f20b17a622eb2a469b7e', function() {
      var key = UTIL.hexToBytes('88bca90e90875a7f0f79c384627bafb2');
      var iv = UTIL.hexToBytes('0123456789abcdef');
      var input = new UTIL.createBuffer(
        UTIL.hexToBytes('50cfd16e0fd7f20b17a622eb2a469b7e'));
      var cipher = RC2.startDecrypting(key, iv, null);
      cipher.update(input);
      cipher.finish();
      ASSERT.equal(cipher.output, 'revolution');
    });

    describe('PKCS#7 padding checks', function() {
      // see GHSA-2j99-9xr9-8qvj and PoC in /tests/pocs/
      var key = UTIL.hexToBytes('00112233445566778899aabbccddeeff');
      var iv = UTIL.hexToBytes('a1a2a3a4a5a6a7a8');
      var msg = 'ABCDEFGHIJKLMNOP';

      // encrypts bytes as given, without adding padding
      function _encryptRaw(iv, bytes) {
        var cipher = RC2.createEncryptionCipher(key, 128);
        cipher.start(iv);
        cipher.update(UTIL.createBuffer(bytes));
        cipher.finish(function() {
          return true;
        });
        return cipher.output.getBytes();
      }

      function _decrypt(iv, ct) {
        var cipher = RC2.createDecryptionCipher(key, 128);
        cipher.start(iv);
        cipher.update(UTIL.createBuffer(ct));
        return cipher.finish() ? cipher.output.getBytes() : false;
      }

      [['cbc', iv], ['ecb', null]].forEach(function(mode) {
        var iv = mode[1];

        it('should decrypt valid PKCS#7 padding (' + mode[0] + ')',
          function() {
            ASSERT.equal(_decrypt(iv, _encryptRaw(iv,
              msg + UTIL.fillString('\x08', 8))), msg);
            ASSERT.equal(_decrypt(iv, _encryptRaw(iv,
              msg + 'abcde\x03\x03\x03')), msg + 'abcde');
            ASSERT.equal(_decrypt(iv, _encryptRaw(iv,
              msg + 'abcdefg\x01')), msg + 'abcdefg');
          });

        var invalid = {
          'zero padding': '\x01\x02\x03\x04\x05\x06\x07\x00',
          'mismatched padding bytes': '\x00\x00\x00\x00\x00\x00\x00\x03',
          'one mismatched padding byte': 'abcd\x04\x05\x04\x04',
          'padding longer than 1 block': UTIL.fillString('\x10', 8),
          'padding as long as the message': UTIL.fillString('\x18', 8)
        };
        Object.keys(invalid).forEach(function(name) {
          it('should reject ' + name + ' (' + mode[0] + ')', function() {
            ASSERT.strictEqual(
              _decrypt(iv, _encryptRaw(iv, msg + invalid[name])), false);
          });
        });
      });

      it('should still use a custom padding function', function() {
        var ct = _encryptRaw(iv, msg + 'xyz\x00\x00\x00\x00\x05');
        var cipher = RC2.createDecryptionCipher(key, 128);
        cipher.start(iv);
        cipher.update(UTIL.createBuffer(ct));
        // ANSI X.923: zero bytes, then the count
        ASSERT.equal(cipher.finish(function(blockSize, buffer) {
          buffer.truncate(buffer.at(buffer.length() - 1));
          return true;
        }), true);
        ASSERT.equal(cipher.output.getBytes(), msg + 'xyz');
      });
    });

    // RFC 2268 section 5 test vectors; effective key sizes that are not a
    // multiple of 8 failed before 1.4.4 (see #1120). Only the first output
    // block is compared, since forge appends a PKCS#7 padding block.
    [
      ['0000000000000000', 63, '0000000000000000', 'ebb773f993278eff'],
      ['ffffffffffffffff', 64, 'ffffffffffffffff', '278b27e42e2f0d49'],
      ['3000000000000000', 64, '1000000000000001', '30649edf9be7d2c2'],
      ['88', 64, '0000000000000000', '61a8a244adacccf0'],
      ['88bca90e90875a', 64, '0000000000000000', '6ccf4308974c267f'],
      ['88bca90e90875a7f0f79c384627bafb2', 64, '0000000000000000',
        '1a807d272bbe5db1'],
      ['88bca90e90875a7f0f79c384627bafb2', 128, '0000000000000000',
        '2269552ab0f85ca6'],
      [
        '88bca90e90875a7f0f79c384627bafb216f80a6f85920584c42fceb0be255daf1e',
        129, '0000000000000000', '5b78d3a43dfff1f1'
      ]
    ].forEach(function(v) {
      it('should match the RFC 2268 vector w/' + v[0].length / 2 +
        ' byte key, ' + v[1] + ' effective bits', function() {
        var cipher = RC2.createEncryptionCipher(UTIL.hexToBytes(v[0]), v[1]);
        cipher.start(null);
        cipher.update(new UTIL.createBuffer(UTIL.hexToBytes(v[2])));
        cipher.finish();
        ASSERT.equal(cipher.output.toHex().substr(0, 16), v[3]);
      });
    });

    describe('key and IV buffers', function() {
      // see GHSA-5gg3-2xj6-mvj6
      var KEY = UTIL.hexToBytes('88bca90e90875a7f0f79c384627bafb2');
      var IV = UTIL.hexToBytes('0123456789abcdef');

      function _run(cipher, iv, input) {
        cipher.start(iv);
        cipher.update(UTIL.createBuffer(input));
        ASSERT.equal(cipher.finish(), true);
        return cipher.output.getBytes();
      }

      it('should not change a key or IV buffer', function() {
        var key = UTIL.createBuffer(KEY);
        var iv = UTIL.createBuffer(IV);
        var expected = _run(RC2.createEncryptionCipher(KEY), IV, 'message');
        for(var i = 0; i < 2; ++i) {
          var data = _run(RC2.createEncryptionCipher(key), iv, 'message');
          ASSERT.equal(UTIL.bytesToHex(data), UTIL.bytesToHex(expected));
          ASSERT.equal(
            _run(RC2.createDecryptionCipher(key), iv, data), 'message');
          ASSERT.equal(key.bytes(), KEY);
          ASSERT.equal(iv.bytes(), IV);
        }
      });

      it('should not change a key buffer in expandKey()', function() {
        var key = UTIL.createBuffer(KEY);
        var expanded = RC2.expandKey(key).toHex();
        ASSERT.equal(expanded, RC2.expandKey(KEY).toHex());
        ASSERT.equal(key.bytes(), KEY);
      });

      it('should not encrypt with an empty key', function() {
        ['', UTIL.createBuffer()].forEach(function(key) {
          ASSERT.throws(function() {
            RC2.createEncryptionCipher(key);
          }, /key is empty/);
        });
      });

      it('should decrypt data encrypted with an emptied buffer', function() {
        // 'message' encrypted by 1.6.0 with a buffer that was used before
        var data = UTIL.hexToBytes('ba42487ec25ee316');
        ASSERT.equal(
          _run(RC2.createDecryptionCipher(''), IV, data), 'message');
      });
    });
  });
})();
