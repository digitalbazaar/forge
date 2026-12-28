var ASSERT = require('assert');
var JSBN = require('../../lib/jsbn');
var UTIL = require('../../lib/util');

describe('jsbn', function() {
  it('should use the Node.js digit size in Node.js', function() {
    // see #1081: Node.js 21+ has a navigator global, which jsbn took as a
    // browser
    if(!UTIL.isNodejs) {
      this.skip();
    }
    ASSERT.equal(new JSBN.BigInteger('1').DB, 28);
  });

  describe('GHSA-5m6q-g25r-mvwx', function() {
    // regression tests for GHSA-5m6q-g25r-mvwx
    // test BigInteger.modInverse does not infinite loop with 0 inputs.
    var BigInteger = JSBN.BigInteger;
    it('should test BigInteger(0).modInverse(0) returns 0', function() {
      var n = BigInteger.ZERO;
      var mod = BigInteger.ZERO;
      var inv = n.modInverse(mod);
      ASSERT(inv.equals(BigInteger.ZERO));
    });
    it('should test BigInteger(0).modInverse(3) returns 0', function() {
      var n = BigInteger.ZERO;
      var mod = new BigInteger('3', 10);
      var inv = n.modInverse(mod);
      ASSERT(inv.equals(BigInteger.ZERO));
    });
    it('should test BigInteger(3).modInverse(0) returns 0', function() {
      var n = new BigInteger('3', 10);
      var mod = BigInteger.ZERO;
      var inv = n.modInverse(mod);
      ASSERT(inv.equals(BigInteger.ZERO));
    });
    it('should test BigInteger(3).modInverse(3) returns 0', function() {
      var n = new BigInteger('3', 10);
      var mod = new BigInteger('3', 10);
      var inv = n.modInverse(mod);
      ASSERT(inv.equals(BigInteger.ZERO));
    });
    it('should test BigInteger(7).modInverse(20) returns 3', function() {
      var n = new BigInteger('7', 10);
      var mod = new BigInteger('20', 10);
      var inv = n.modInverse(mod);
      ASSERT(inv.equals(new BigInteger('3', 10)));
    });
  });

  describe('GHSA-h6cr-wjv9-3cpp', function() {
    // regression tests for GHSA-h6cr-wjv9-3cpp
    // (incomplete fix of GHSA-5m6q-g25r-mvwx)
    // test BigInteger.modInverse does not infinite loop with negative inputs.
    var BigInteger = JSBN.BigInteger;
    it('should test BigInteger(-1).modInverse(7) returns 0', function() {
      var n = new BigInteger('-1', 10);
      var mod = new BigInteger('7', 10);
      var inv = n.modInverse(mod);
      ASSERT(inv.equals(BigInteger.ZERO));
    });
    it('should test BigInteger(-65537).modInverse(phi) returns 0', function() {
      var n = new BigInteger('-65537', 10);
      var mod = new BigInteger('123456789012345678901234567890', 10);
      var inv = n.modInverse(mod);
      ASSERT(inv.equals(BigInteger.ZERO));
    });
    it('should test BigInteger(3).modInverse(-7) returns 0', function() {
      var n = new BigInteger('3', 10);
      var mod = new BigInteger('-7', 10);
      var inv = n.modInverse(mod);
      ASSERT(inv.equals(BigInteger.ZERO));
    });
    it('should test BigInteger(-3).modInverse(-7) returns 0', function() {
      var n = new BigInteger('-3', 10);
      var mod = new BigInteger('-7', 10);
      var inv = n.modInverse(mod);
      ASSERT(inv.equals(BigInteger.ZERO));
    });
    it('should test BigInteger(3).modInverse(7) returns 5', function() {
      var n = new BigInteger('3', 10);
      var mod = new BigInteger('7', 10);
      var inv = n.modInverse(mod);
      ASSERT(inv.equals(new BigInteger('5', 10)));
    });
    it('should test BigInteger(10).modInverse(7) returns 5', function() {
      var n = new BigInteger('10', 10);
      var mod = new BigInteger('7', 10);
      var inv = n.modInverse(mod);
      ASSERT(inv.equals(new BigInteger('5', 10)));
    });
  });

  describe('modPow with a modulus that is not positive', function() {
    // test BigInteger.modPow does not infinite loop
    var BigInteger = JSBN.BigInteger;
    [['5', '3', '0'], ['5', '65537', '0'], ['5', '65537', '-7'],
      ['5', '36893488147419103233', '-65537'], ['5', '0', '0']
    ].forEach(function(args) {
      it('should return 0 for BigInteger(' + args[0] + ').modPow(' +
        args[1] + ', ' + args[2] + ')', function() {
        var values = args.map(function(value) {
          return new BigInteger(value, 10);
        });
        ASSERT(values[0].modPow(values[1], values[2]).equals(BigInteger.ZERO));
      });
    });
    it('should return 3 for BigInteger(5).modPow(65537, 7)', function() {
      var n = new BigInteger('5', 10);
      var rval = n.modPow(new BigInteger('65537', 10), new BigInteger('7', 10));
      ASSERT.equal(rval.toString(10), '3');
    });
  });
});
