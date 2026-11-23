/*
 * Regression Test for GHSA-c2f4-jhh5-6jxf
 * Verifies that form field names can't add properties to Object.prototype
 * or Object in forge.form.serialize().
 */
var assert = require('assert');
var util = require('../../lib/util');

describe('GHSA-c2f4-jhh5-6jxf Security Patch', function() {
  var form;
  var savedJQuery;
  var hadJQuery;

  // a jQuery form object only needs serializeArray()
  function serialize(fields, sep, dict) {
    return form.serialize({
      serializeArray: function() {
        return fields;
      }
    }, sep, dict);
  }

  before(function() {
    // lib/form.js needs a global jQuery when it is loaded; provide the parts
    // it uses if there isn't one
    var scope = util.globalScope;
    hadJQuery = 'jQuery' in scope;
    savedJQuery = scope.jQuery;
    if(!scope.jQuery) {
      scope.jQuery = {
        each: function(obj, fn) {
          for(var i = 0; i < obj.length; ++i) {
            if(fn.call(obj[i], i, obj[i]) === false) {
              break;
            }
          }
          return obj;
        },
        isArray: function(x) {
          return Object.prototype.toString.call(x) === '[object Array]';
        }
      };
    }
    form = require('../../lib/form');
  });

  after(function() {
    if(hadJQuery) {
      util.globalScope.jQuery = savedJQuery;
    } else {
      delete util.globalScope.jQuery;
    }
  });

  afterEach(function() {
    // undo any changes so a failure doesn't affect other tests
    delete Object.prototype.polluted;
    delete Object.prototype.undefined;
    delete Object.polluted;
  });

  it('should not set Object.prototype properties', function() {
    var names = [
      '__proto__[polluted]',
      '__proto__.polluted',
      'a[__proto__][polluted]',
      'constructor[prototype][polluted]',
      'constructor.prototype.polluted',
      '__proto__[]'
    ];
    for(var i = 0; i < names.length; ++i) {
      serialize([{name: 'a[x]', value: '1'}, {name: names[i], value: 'yes'}]);
      assert.equal(({}).polluted, undefined, names[i]);
      assert.equal(({}).undefined, undefined, names[i]);
    }
    serialize([{name: '__proto__/polluted', value: 'yes'}], '/');
    assert.equal(({}).polluted, undefined);
  });

  it('should not set Object properties', function() {
    var rval = serialize([{name: 'constructor[polluted]', value: 'yes'}]);
    assert.equal(Object.polluted, undefined);
    assert.deepEqual(rval, {constructor: {polluted: 'yes'}});
  });

  it('should not map names to __proto__ with a dictionary', function() {
    serialize(
      [{name: 'evil[polluted]', value: 'yes'}], '.', {evil: '__proto__'});
    assert.equal(({}).polluted, undefined);
    // only own dictionary entries are used
    var rval = serialize(
      [{name: 'constructor', value: 'c'}, {name: 'renamed', value: 'r'}],
      '.', {renamed: 'name'});
    assert.deepEqual(rval, {constructor: 'c', name: 'r'});
  });

  it('should still serialize normal fields', function() {
    var rval = serialize([
      {name: 'display[name]', value: 'alice'},
      {name: 'display.lang', value: 'en'},
      {name: 'tags[]', value: 'a'},
      {name: 'tags[]', value: 'b'},
      {name: 'list[0]', value: 'x'},
      {name: 'list[1]', value: 'y'},
      {name: 'dup', value: '1'},
      {name: 'dup', value: '2'},
      {name: 'toString', value: 's'}
    ]);
    assert.deepEqual(rval, {
      display: {name: 'alice', lang: 'en'},
      tags: ['a', 'b'],
      list: ['x', 'y'],
      dup: ['1', '2'],
      toString: 's'
    });
  });
});
