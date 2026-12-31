var ASSERT = require('assert');
var ASN1 = require('../../lib/asn1');
var JSBN = require('../../lib/jsbn');
var MD = require('../../lib/md.all');
var PKI = require('../../lib/pki');
var UTIL = require('../../lib/util');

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

  var _pem_sha256 = {
    privateKey: '-----BEGIN RSA PRIVATE KEY-----\r\n' +
      'MIIEpAIBAAKCAQEAgqu7/2ntXa9rzqiUvDD2swStK8w7MFtha/OiwzEDJng7mZUs\r\n' +
      'uy7Neqh5S1Z+nWq7NP51ol//tnNCrWM6VozrJKTAEC2qj3k+bMWnjuTU7sTJHpoZ\r\n' +
      '9wdCqS9q7oOJhqwBxS7M9l8LNA+6I4Qj1bY1g2XeZsxEjJfCvILa3yBzztL3CxSF\r\n' +
      'R36FoOo9IpzYlVcE9mqTdJgTwR43ZsFNCRAkfSqJjLKy1A2+aDxUcrom2OrLSITI\r\n' +
      'CWqz5R1hFIIIB0aprjpz5F2MunciUAhTjUqrQPCtw17wmwmaeXZsu0zoq9P/VtKE\r\n' +
      'AxtQkS4tqgnodBzmmgM8YemjkJAVHQzkH8jiGQIDAQABAoIBAQAMuYiPMNOKogCP\r\n' +
      'mV8SjHoZqMTsVPEWnm94QbuB4o35+w9iv2IhwEcGQM2/BmdCERi16mmuLEcMj2DY\r\n' +
      '3abastJbOSfy61+GpTntAbp1cddCgStMrZkFs1FMhG+XVnvX/3wUpaAUBeFjanyn\r\n' +
      '5MBQmXPQneTwgcfTIRw3m06RF+nvI/ssIz6oHTDTTwRanTa64KYCww/fcX0XCLGw\r\n' +
      'D4GYaRrBLvglp27omQCLuCBp1Dedwx5+JRnybyQm1ZYVJ0kirD/qVDRJqQN6z2N/\r\n' +
      '3XmvOc6yNnzNQwKDlFFs6VxLG/i/sv+TekiPIP2LIQ1V/0ojUJriRdPAe/dhER5E\r\n' +
      'ku2n+k75AoGBAPDUZNyqPqFTUaLj6mdTEIvLbG0Dx0/EZTalUohFUBpJSxSUuNIS\r\n' +
      '6z+2dohTO5qj6Mv1JpXqXEWmRQisBl8ibizD5KJkgQW0EptmJf5BU9bnqYllgjZj\r\n' +
      'jJsBixFFcwbFUwD4vg7NjYrxEv2Wjv8II0rVNbEh61F35vMNdmgMsu0TAoGBAIrm\r\n' +
      '7NbFDDBWREyFZKZdVhTo2AR8JyWuWdOO7EFbv+mzHy7TkgscwYlV4yeU/+TG6KLG\r\n' +
      'WPo5AX2mWL/zI2Zjd2Quw002e6Y9ZIO8CUK8iocrvhNy+Bfli2XyjYZxRIILQeKX\r\n' +
      'ID/h+gyzViKOXFclbUkubnm/kEGwWO8hRQvh/TWjAoGAUwbGZxUCVpfk8yVkMI8A\r\n' +
      'i1FsZgEBe8yXoElKtNRAk29lRQko1rPTCrobD1CyodOUdIxl6xVLDnAOKLk10SKL\r\n' +
      'nT9D2YCQwqicKZsDyi43e0WOu2GVjK6xUNctXJz21QS+Yv1eeLgA7j/Cbk6zqdTi\r\n' +
      'ZfAvfIvXFtUhd/XSNnj6TqUCgYBKGrE4U6ARGbUObgwohZsrRJ4apnHsNHxP1exN\r\n' +
      'Yjmc4Kc+QDmmHA1Uy7GIqIFs+IGcdd16gXc+JcUrgvfb5C0KEbi4NNz67730WhlG\r\n' +
      'tXfibX/WuHuLpDceiKzgkQVPq9nWnXHjIxhYNkU54mF5TMplRJRD9+NqaD7KNSG1\r\n' +
      'GTgRqQKBgQCSJ2W29p2uOrl+OcogFMSfZYkwJsKR25S/c7BAvsH7dVdtqSdBsRg2\r\n' +
      'zWEwWAGyd7BJsZd0gVCea9CHfZYwDoCC4nA7sRFVLAqWfRsmrALORIiXHBYD6SrL\r\n' +
      'H1G4nr6HK6/Ur0WTQQmwyz1Yw+ZhyShVRo+9NN2a3gA1n25wP3n6gQ==\r\n' +
      '-----END RSA PRIVATE KEY-----\r\n',
    publicKey: '-----BEGIN PUBLIC KEY-----\r\n' +
      'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAgqu7/2ntXa9rzqiUvDD2\r\n' +
      'swStK8w7MFtha/OiwzEDJng7mZUsuy7Neqh5S1Z+nWq7NP51ol//tnNCrWM6Vozr\r\n' +
      'JKTAEC2qj3k+bMWnjuTU7sTJHpoZ9wdCqS9q7oOJhqwBxS7M9l8LNA+6I4Qj1bY1\r\n' +
      'g2XeZsxEjJfCvILa3yBzztL3CxSFR36FoOo9IpzYlVcE9mqTdJgTwR43ZsFNCRAk\r\n' +
      'fSqJjLKy1A2+aDxUcrom2OrLSITICWqz5R1hFIIIB0aprjpz5F2MunciUAhTjUqr\r\n' +
      'QPCtw17wmwmaeXZsu0zoq9P/VtKEAxtQkS4tqgnodBzmmgM8YemjkJAVHQzkH8ji\r\n' +
      'GQIDAQAB\r\n' +
      '-----END PUBLIC KEY-----\r\n',
    certificate: '-----BEGIN CERTIFICATE-----\r\n' +
      'MIIECTCCAvGgAwIBAgIBATANBgkqhkiG9w0BAQsFADBpMRQwEgYDVQQDEwtleGFt\r\n' +
      'cGxlLm9yZzELMAkGA1UEBhMCVVMxETAPBgNVBAgTCFZpcmdpbmlhMRMwEQYDVQQH\r\n' +
      'EwpCbGFja3NidXJnMQ0wCwYDVQQKEwRUZXN0MQ0wCwYDVQQLEwRUZXN0MB4XDTE1\r\n' +
      'MTAwOTE3NTc1NloXDTE2MTAwOTE3NTc1NlowaTEUMBIGA1UEAxMLZXhhbXBsZS5v\r\n' +
      'cmcxCzAJBgNVBAYTAlVTMREwDwYDVQQIEwhWaXJnaW5pYTETMBEGA1UEBxMKQmxh\r\n' +
      'Y2tzYnVyZzENMAsGA1UEChMEVGVzdDENMAsGA1UECxMEVGVzdDCCASIwDQYJKoZI\r\n' +
      'hvcNAQEBBQADggEPADCCAQoCggEBAIKru/9p7V2va86olLww9rMErSvMOzBbYWvz\r\n' +
      'osMxAyZ4O5mVLLsuzXqoeUtWfp1quzT+daJf/7ZzQq1jOlaM6ySkwBAtqo95PmzF\r\n' +
      'p47k1O7EyR6aGfcHQqkvau6DiYasAcUuzPZfCzQPuiOEI9W2NYNl3mbMRIyXwryC\r\n' +
      '2t8gc87S9wsUhUd+haDqPSKc2JVXBPZqk3SYE8EeN2bBTQkQJH0qiYyystQNvmg8\r\n' +
      'VHK6Jtjqy0iEyAlqs+UdYRSCCAdGqa46c+RdjLp3IlAIU41Kq0DwrcNe8JsJmnl2\r\n' +
      'bLtM6KvT/1bShAMbUJEuLaoJ6HQc5poDPGHpo5CQFR0M5B/I4hkCAwEAAaOBuzCB\r\n' +
      'uDAMBgNVHRMEBTADAQH/MAsGA1UdDwQEAwIC9DA7BgNVHSUENDAyBggrBgEFBQcD\r\n' +
      'AQYIKwYBBQUHAwIGCCsGAQUFBwMDBggrBgEFBQcDBAYIKwYBBQUHAwgwEQYJYIZI\r\n' +
      'AYb4QgEBBAQDAgD3MCwGA1UdEQQlMCOGG2h0dHA6Ly9leGFtcGxlLm9yZy93ZWJp\r\n' +
      'ZCNtZYcEfwAAATAdBgNVHQ4EFgQUyX839dHHD+pAfU9F5t/rpQaq3LQwDQYJKoZI\r\n' +
      'hvcNAQELBQADggEBAGfr9yMwTXoHbZAj/8bRCfKUUg/xIbQY0RtuDwGKBnzVcz7r\r\n' +
      'NpocyEBUFvlbsXK4Dwpql41nYPwEpmm486gpWDqSBB0p0jF3HNHihKhCcR0LDQLt\r\n' +
      'hBP7SbX76uL4cHoJkbAVbc4FGARCkE7eVZ0sBWUPmLqVh2JmzlC3geq7Obs7HCvq\r\n' +
      'eStorsBlDZt27/N+xhvxdUTGJgiTBxk6BrRLGxUeor9TLRpZ2wsoMSnkIcQyooZ4\r\n' +
      'iGAZsqUyanWODz0o6R02kSpTA3zx6LssLuLdnxfi1EmHMSM27Lxuw308XzirTxM2\r\n' +
      '/N0H5AwUc057+HoygLPfddxOfxHGXz4VmEKMcJ8=\r\n' +
      '-----END CERTIFICATE-----\r\n'
  };

  var _pem_sha512 = {
    privateKey: '-----BEGIN RSA PRIVATE KEY-----\r\n' +
      'MIIEowIBAAKCAQEAmy+xwQpZMYkMWHhw+kh2TDGbG+AF1w6BFVQ6CduEjUzD5d/j\r\n' +
      'URtkaeb0RO/uba+J92DMgJJLWlcTe5FpQMb2lxOrNoYP+suWnNxU7QD5vQ4OiJ+i\r\n' +
      '3nTMly9LMB3BEEea2ZJRpVboJxRBeGl6pKz4obFfoFxqtSww38Cw8h5Nplt+LXR/\r\n' +
      'wq8yCpmN9hTE4CSw8iioIqxOZem3sz4//jcMHJ5/aiTjXwseE8eWjaVfvpDESuwQ\r\n' +
      'MNjfJYYP0onzEZmTtztyAspsyf0GZBjd1ew2nVCY0cCkQ1+tqYk7H9rjlj1PxduC\r\n' +
      'a4aGVKZjIBFnZXhCE23znOgVt9PxFMPUrmHwqwIDAQABAoIBAC68UWMak7wIUxB9\r\n' +
      'zUCC/CV8NwNRF1EqDBP5VrVLSAMp4EFliNcPUdFW/a+ZNowP9pPqsgvygwEFAlgP\r\n' +
      'dcxNX0wmX0S/YSadk5FQBb+OsKeQCS56LRmjwU2yr4khHNijR+5IU5BguO+z+Pej\r\n' +
      'hIz9jq9bdLoduwEu+tUX+fIg0C/OGfxKQrOXIW3hiJDilx2Bt+eyUYrtIxBhwNC9\r\n' +
      'jwwMCUFlcbvQSwq+Vx50v2LVjqalJMdMLQiULsF9nPw7EdUJz+aoM4STv7l4miXi\r\n' +
      'utkF4xlAl8lnJKOycsFPbqBBaypZoY3O3mKkWtSFRjD4oNW/juBGHTimPWRYgW3V\r\n' +
      'Q+IVHpkCgYEA75+vMp2Expq+iCa+UoV48HIVdiCaCk4vRedVe4IHyWxEkaliCHga\r\n' +
      'e9wAsxWipDxROv3yoLxlbddnZSD2YaYaIALH/xpSWlcBHZupyq6jNF7R+14Yx155\r\n' +
      '88iGyoYKNE2VrcVlL164LIqaEB4lxYanhotwqcC5O6IOhpZZ7jSC/H8CgYEApcq9\r\n' +
      '/G5po1BgYVZ2hdxTqdx8wniWaQNd7EVpogBhJ4KLC+tN42+vBHJT6BQp/PFRWjY5\r\n' +
      'fiC1zwI8ufL12F4T8+ZcQVZkHpLjKporYolYmQm/T8wNDwOziYB67Jp9M2EHdei/\r\n' +
      'HNo2FUsXRm+Tb1utiQn7AyJ6PHwwJAU1LbtYpdUCgYEAg4R/YiZ2c5MHNC8fkqdT\r\n' +
      'Q5U6FkW6hiF3bMSVdF5f67uSvufauI9C6exMLf6X79BzPQ+YlYQRn4H0a9r1n47N\r\n' +
      'E/iy0F8gCBlssVV4kZfcV6gbU/3HV9WQ1a6f3JRJEX/rwR5wdNll+HxyJpqFXK6V\r\n' +
      'UBFEWsc+Y26EznXDEiycH/0CgYBxwfMqSfhh/ryjDVi18L/XRVq1dVh/JbhEbjxU\r\n' +
      '1D3VhlUyEHqZHADS5D9+dpd433wakipQyND3AWn5jSPzGlpGeEHE8yovcEo+6Rnr\r\n' +
      'uqH4ICAM+M3dB4UhS+8MedR+dI1R8ilv+qoxYhzOT7CyMA2agiaht/53kh7WGFys\r\n' +
      'zGe/IQKBgALJnE5CVQLaJgFcWGH2rnD6hWVh1DdV8ockzLg7ulUW0U5gueHWnaWv\r\n' +
      'PhP/P0YWF250IWmEm73LCZi3Cv3gBIwvn5pV3GHjMUexTQ3iODsGC8SdL0svnUTc\r\n' +
      '5/VlSjAKS4Mn9gwutcXX9/Y2AJa4O6S/QfAQeU5aqkk/Fs+31ose\r\n' +
      '-----END RSA PRIVATE KEY-----\r\n',
    publicKey: '-----BEGIN PUBLIC KEY-----\r\n' +
      'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmy+xwQpZMYkMWHhw+kh2\r\n' +
      'TDGbG+AF1w6BFVQ6CduEjUzD5d/jURtkaeb0RO/uba+J92DMgJJLWlcTe5FpQMb2\r\n' +
      'lxOrNoYP+suWnNxU7QD5vQ4OiJ+i3nTMly9LMB3BEEea2ZJRpVboJxRBeGl6pKz4\r\n' +
      'obFfoFxqtSww38Cw8h5Nplt+LXR/wq8yCpmN9hTE4CSw8iioIqxOZem3sz4//jcM\r\n' +
      'HJ5/aiTjXwseE8eWjaVfvpDESuwQMNjfJYYP0onzEZmTtztyAspsyf0GZBjd1ew2\r\n' +
      'nVCY0cCkQ1+tqYk7H9rjlj1PxduCa4aGVKZjIBFnZXhCE23znOgVt9PxFMPUrmHw\r\n' +
      'qwIDAQAB\r\n' +
      '-----END PUBLIC KEY-----\r\n',
    certificate: '-----BEGIN CERTIFICATE-----\r\n' +
      'MIIECTCCAvGgAwIBAgIBATANBgkqhkiG9w0BAQ0FADBpMRQwEgYDVQQDEwtleGFt\r\n' +
      'cGxlLm9yZzELMAkGA1UEBhMCVVMxETAPBgNVBAgTCFZpcmdpbmlhMRMwEQYDVQQH\r\n' +
      'EwpCbGFja3NidXJnMQ0wCwYDVQQKEwRUZXN0MQ0wCwYDVQQLEwRUZXN0MB4XDTE1\r\n' +
      'MTAwOTE4MDEwOVoXDTE2MTAwOTE4MDEwOVowaTEUMBIGA1UEAxMLZXhhbXBsZS5v\r\n' +
      'cmcxCzAJBgNVBAYTAlVTMREwDwYDVQQIEwhWaXJnaW5pYTETMBEGA1UEBxMKQmxh\r\n' +
      'Y2tzYnVyZzENMAsGA1UEChMEVGVzdDENMAsGA1UECxMEVGVzdDCCASIwDQYJKoZI\r\n' +
      'hvcNAQEBBQADggEPADCCAQoCggEBAJsvscEKWTGJDFh4cPpIdkwxmxvgBdcOgRVU\r\n' +
      'OgnbhI1Mw+Xf41EbZGnm9ETv7m2vifdgzICSS1pXE3uRaUDG9pcTqzaGD/rLlpzc\r\n' +
      'VO0A+b0ODoifot50zJcvSzAdwRBHmtmSUaVW6CcUQXhpeqSs+KGxX6BcarUsMN/A\r\n' +
      'sPIeTaZbfi10f8KvMgqZjfYUxOAksPIoqCKsTmXpt7M+P/43DByef2ok418LHhPH\r\n' +
      'lo2lX76QxErsEDDY3yWGD9KJ8xGZk7c7cgLKbMn9BmQY3dXsNp1QmNHApENframJ\r\n' +
      'Ox/a45Y9T8XbgmuGhlSmYyARZ2V4QhNt85zoFbfT8RTD1K5h8KsCAwEAAaOBuzCB\r\n' +
      'uDAMBgNVHRMEBTADAQH/MAsGA1UdDwQEAwIC9DA7BgNVHSUENDAyBggrBgEFBQcD\r\n' +
      'AQYIKwYBBQUHAwIGCCsGAQUFBwMDBggrBgEFBQcDBAYIKwYBBQUHAwgwEQYJYIZI\r\n' +
      'AYb4QgEBBAQDAgD3MCwGA1UdEQQlMCOGG2h0dHA6Ly9leGFtcGxlLm9yZy93ZWJp\r\n' +
      'ZCNtZYcEfwAAATAdBgNVHQ4EFgQUaC1StQewfZ4bMUDUsnpzy/4+CZ8wDQYJKoZI\r\n' +
      'hvcNAQENBQADggEBAGy58GzpSG3KAv0DILJPWhtxTRvbnd02AWO6fhCdx+siyQ02\r\n' +
      'aKgkf1sAS0MGDDMGiwMKvBTz8+8HnfFx6cA7NG7xtuw9m8yb1LeNLbOc3/TCrG/U\r\n' +
      'A27ZediP+hCqElB9MtNHyOx/vv+gdKXTFDG4PlykNFmFsGjrA+sA0OtwKRLPQCxp\r\n' +
      'rUtGw+cw+xy3O68/unCl86wc8PA5r4uAaQBXdWThpAL0KJI1ky7auUwpsR+aWILJ\r\n' +
      '0x6a9LOUnCMbbOTN31vRweFxD0qS2J8QMDkfNflvEWmpIZHF4UEoietXk+suP9tc\r\n' +
      '87rtT63BEY6KcZJJ+oDnKiZuAujmf1iezC+YORs=\r\n' +
      '-----END CERTIFICATE-----\r\n'
  };

  var _pem_same_subject = [
    '-----BEGIN CERTIFICATE-----\r\n' +
    'MIIBrDCCARWgAwIBAgIBATANBgkqhkiG9w0BAQUFADAAMB4XDTE2MDgwNDE0NDcw\r\n' +
    'MFoXDTE3MDgwNDE0NDcwMFowGTEXMBUGA1UEAxMOQ2VydCBBdXRob3JpdHkwgZ8w\r\n' +
    'DQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBAMsBaqRGPC6bZh22NMmATSZq6E70SLfN\r\n' +
    'esKFOG337k2belUHr9tXU2699p0fJjNgDntNTo+0Sfu5mMa+zAUqJ3PzQcJ2NVY7\r\n' +
    'tYPqhDoPPooi8gv5F7EZZzZZ1FfkdHMSJVOwEn2ZAskN7eJyycibKIwRWu1ky8AK\r\n' +
    'M6lZvzGgDaORAgMBAAGjHTAbMAwGA1UdEwQFMAMBAf8wCwYDVR0PBAQDAgLEMA0G\r\n' +
    'CSqGSIb3DQEBBQUAA4GBACYSi4PVsQVBu8vgUwDWNJs6+Qvuo4FtRuQNDg+aOa/O\r\n' +
    'MyOQBv3flEHNGrg7BN72tAdmlZLjp/dz87u8AwRNdW0KqF3zYI9Hsni3JDQjC/ga\r\n' +
    '//Si48IbHpJrApQD7y9wwO4xjZbHQPRQ8BUJZgg57xeQqDe95vnQ62c7Eqdt97e9\r\n' +
    '-----END CERTIFICATE-----\r\n',
    '-----BEGIN CERTIFICATE-----\r\n' +
    'MIIBrzCCARigAwIBAgIBAjANBgkqhkiG9w0BAQUFADAAMB4XDTE2MDgwNDE0NDcw\r\n' +
    'MFoXDTE4MDgwNDE0NDcwMFowGTEXMBUGA1UEAxMOQ2VydCBBdXRob3JpdHkwgZ8w\r\n' +
    'DQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBAOepv6vtleShp+A4XwJwqVAoAkEeR3dG\r\n' +
    '6ogwYTNMTtLMXoYYXPj3UnKSUbK0XiCY/UK1rSC6/jp8OMb9xvVZ5+AH3y7h2FRm\r\n' +
    'gNLGGjuBPnfBea6FEuptk+//eheAQ0wl6Wre96zxILSyrPzBy8F91Ht/psO0WXIl\r\n' +
    'dfh/XHhBY3D1AgMBAAGjIDAeMA8GA1UdEwQIMAYBAf8CAQIwCwYDVR0PBAQDAgKE\r\n' +
    'MA0GCSqGSIb3DQEBBQUAA4GBAIYjbuzf2dANljhEgAWVPeu50OJJYLoV5umRQjXF\r\n' +
    'WfXc53ODU0usuHeeH14a63zW1jqfHgc475WEMgMLL/k0FechIuC9AdcDEgzGmBSG\r\n' +
    'PDV8nxhU98gpj6I7ewsVk31WDQhFYeSuYJiDiiL47P0BXJLWb+86fFiQklsm5y0h\r\n' +
    'Xt0s\r\n' +
    '-----END CERTIFICATE-----\r\n'
  ];

  var _pem_past_2050 = {
    privateKey: '-----BEGIN PRIVATE KEY-----\r\n' +
      'MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCtQM1R5VoB8Hrr\r\n' +
      'hdL514H+oQN/FSIiHXsdoZlQqUEQ7yUBgC2c7fbq4Wm9AUHBkc/KfUGb9+ZeX6xo\r\n' +
      '6L06M57QBD8nkSTStNHozlOwjnKu7DnlyW4j3ej9rBZzshLzAvWGZkx5sR1Eyz/2\r\n' +
      '2Ns9PL+S4h3eiRGpTw3g3geI1wxBv3CCb/LUF5Wa4NWwIU1GP9S6d8MrOb3WGhR3\r\n' +
      '64ZxajxSeX8R9WLsAo1Qx0dhsJ/UMwIibZ3hA9y1VBma2QyqQMzdY9OYC4oyE646\r\n' +
      'WfyJzHscpc6KNiVsWnYDP9+NStQlvaXMwhaPFpyVkLLB0vHho4oMXgEDTCH1iIe4\r\n' +
      'YGw01wQ/AgMBAAECggEAdx1wjHfFNEQkHr25WbDDXU9SWhMrjoz6UlsCT6SuaXgh\r\n' +
      '1zBLK/OnqcEks5+jl/QqCqunahY8OnJI1S/+uX84Fwh0az2tNXjAQPFqNJ8bVgxv\r\n' +
      'mf6tTNeLEq04Gn856/4C1E6NEbWly+B5r7tUsHuNsuznYFKY4/DIN+wu/fPsJ17X\r\n' +
      'vbZiev6+OID/XCKPYWNRYiszBcmktGM5L+JLcYYPpxFYGFtw+khhUlazx0OmIuDB\r\n' +
      'AaePTtyXb1qQNKHv6wy7l+BTBKAlxoQQHMCw5qsnCr9RHed7LJr0kssUbVaseUOg\r\n' +
      'KMWtRG0Ms3ovOPWsVFC509gbGal8q+NSwyKd07SlQQKBgQDZX6bwE1H+V7r5GJwz\r\n' +
      'EGRLrMUDbbCb2qqZcSn+TCk9hsJ6jeSwz9KjZ2qONcmMl3WY6XAOdTjmJZl20wF9\r\n' +
      'GV58pZAoPhLh6tByX9RlUffXz+1KKMP0/5cxmwV8N0RBWrHcmRc6yMwJGZE7qBUh\r\n' +
      'JX/77xj9yPoDW+uOSGp+f0nZMQKBgQDMChqQF1cw7iIljzmtOhSnSEiCH7WYCJgp\r\n' +
      'um7KEGfFXxbNX07g6pojdjVFFf9uA6tPaiTnwXLc8wI8yiuwt8yPh60QTrcW/E/0\r\n' +
      '+iQQGkwrFvWybbEuI++K6rOXdNMq7FEU467qN26lzHpagSEn6bXdss8L7AOcGRif\r\n' +
      '0E/rSXlYbwKBgQDHFAA6vScJzmUxvyVG6ws/90IT6sClbHVzxB1WhX/7llDElvFM\r\n' +
      'MXlTJ+KBzacB+LC904VJ6Hes5+CN35/sZ3COrb7B7F+0wi4XocZO6OwYnZhPo9gb\r\n' +
      'qH1a9APpCGCdjid4xkhtEPs0llLZlQ2M5uA45ng37Xlz3Bp2m8HUilUi8QKBgQCa\r\n' +
      'RpV5F7zciWIWRipVGZJePeBdSz6SOwVan9V/QVJFQTXLiWHp3Fk5sPpsR0rAU1Pn\r\n' +
      'kxlehr2j5LZvYmoQj5jDedHYf7weTB7k23IDHu8ysYSLKjeK7K8FuZqbTUERtmdE\r\n' +
      'RTePbuRhxq9I2VRJioPxom680/KSx8L/q5GSFRcETwKBgDZhnBZ7+dIKlPAgfwPC\r\n' +
      'OCA2kKE+5UxyeAUeojNrSfHGdzF891PX+90D7sPfJi7SJU4E/UOMG/u8wUv5i2/+\r\n' +
      '/nKOI6NwKB/m0FqpvxamuNJapn9RQ9bC7oz0Rj2Tho90mohwQG4DHF2uO8364Wb+\r\n' +
      '9Bu1FCWmILPGcJM5iw6TJPA0\r\n' +
      '-----END PRIVATE KEY-----\r\n',
    certificate: '-----BEGIN CERTIFICATE-----\r\n' +
      'MIIDqjCCApKgAwIBAgIJAJvrXrdlRWTTMA0GCSqGSIb3DQEBCwUAMGgxCzAJBgNV\r\n' +
      'BAYTAlVTMRAwDgYDVQQIDAdWaXJnaW5hMRMwEQYDVQQHDApCbGFja3NidXJnMQ0w\r\n' +
      'CwYDVQQKDARUZXN0MQ0wCwYDVQQLDARUZXN0MRQwEgYDVQQDDAtleGFtcGxlLm9y\r\n' +
      'ZzAiGA8yMDUwMDIwMTIzMDAyOVoYDzIwNTEwMjAxMjMwMDI5WjBoMQswCQYDVQQG\r\n' +
      'EwJVUzEQMA4GA1UECAwHVmlyZ2luYTETMBEGA1UEBwwKQmxhY2tzYnVyZzENMAsG\r\n' +
      'A1UECgwEVGVzdDENMAsGA1UECwwEVGVzdDEUMBIGA1UEAwwLZXhhbXBsZS5vcmcw\r\n' +
      'ggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCtQM1R5VoB8HrrhdL514H+\r\n' +
      'oQN/FSIiHXsdoZlQqUEQ7yUBgC2c7fbq4Wm9AUHBkc/KfUGb9+ZeX6xo6L06M57Q\r\n' +
      'BD8nkSTStNHozlOwjnKu7DnlyW4j3ej9rBZzshLzAvWGZkx5sR1Eyz/22Ns9PL+S\r\n' +
      '4h3eiRGpTw3g3geI1wxBv3CCb/LUF5Wa4NWwIU1GP9S6d8MrOb3WGhR364ZxajxS\r\n' +
      'eX8R9WLsAo1Qx0dhsJ/UMwIibZ3hA9y1VBma2QyqQMzdY9OYC4oyE646WfyJzHsc\r\n' +
      'pc6KNiVsWnYDP9+NStQlvaXMwhaPFpyVkLLB0vHho4oMXgEDTCH1iIe4YGw01wQ/\r\n' +
      'AgMBAAGjUzBRMB0GA1UdDgQWBBRxifZwjEsDjYgbajBq+e1r4krdwjAfBgNVHSME\r\n' +
      'GDAWgBRxifZwjEsDjYgbajBq+e1r4krdwjAPBgNVHRMBAf8EBTADAQH/MA0GCSqG\r\n' +
      'SIb3DQEBCwUAA4IBAQB0V8zdJ1WebOvZNwl6WcbzNJRQePPnGp9pAbGuqpLZHvs6\r\n' +
      'geAocgmEqleGOsU9GT30MV1vtkR1IY6CWkVPeSiXS43HT8enoYCJX3AZd6ItUrQH\r\n' +
      '8UonY8UqAmzsGLO+ttO5o6kEY6K0e1QUdmFkOh9Z6M9U3s3DASwrKQ/xFlHQ2mNi\r\n' +
      'h7pKaH2+XlDTrCjhO1ip0n4AwG5lgFJpJlVOZ9+Axzc146q/YZqrhXHYU152Wqo/\r\n' +
      'mFlygydsKNwWdpK5fwGBZkBR8AsZvNZaQ9Rr3Rr3y5Xz7+aPfLfWF5hW+d11ghuy\r\n' +
      'FDeZMUBehXXEJLXrirfmO2KFmy3iKrniJDDa35Lg\r\n' +
      '-----END CERTIFICATE-----\r\n'
  };

  describe('x509', function() {
    it('should convert SHA-1 based certificate to/from PEM', function() {
      var certificate = PKI.certificateFromPem(_pem.certificate);
      ASSERT.equal(PKI.certificateToPem(certificate), _pem.certificate);
    });

    it('should convert SHA-256 based certificate to/from PEM', function() {
      var certificate = PKI.certificateFromPem(_pem_sha256.certificate);
      ASSERT.equal(PKI.certificateToPem(certificate), _pem_sha256.certificate);
    });

    it('should convert certificate not before < 2050 < not after to/from PEM', function() {
      var certificate = PKI.certificateFromPem(_pem_past_2050.certificate);
      ASSERT.equal(PKI.certificateToPem(certificate), _pem_past_2050.certificate);
    });

    it('should convert SHA-512 based certificate to/from PEM', function() {
      var certificate = PKI.certificateFromPem(_pem_sha512.certificate);
      ASSERT.equal(PKI.certificateToPem(certificate), _pem_sha512.certificate);
    });

    it('should verify SHA-1 based self-signed certificate', function() {
      var certificate = PKI.certificateFromPem(_pem.certificate);
      ASSERT.ok(certificate.verify(certificate));
    });

    it('should verify SHA-256 based self-signed certificate', function() {
      var certificate = PKI.certificateFromPem(_pem_sha256.certificate);
      ASSERT.ok(certificate.verify(certificate));
    });

    it('should verify SHA-512 based self-signed certificate', function() {
      var certificate = PKI.certificateFromPem(_pem_sha512.certificate);
      ASSERT.ok(certificate.verify(certificate));
    });

    it('should verify not before < 2050 < not after self-signed certificate', function() {
      var certificate = PKI.certificateFromPem(_pem_past_2050.certificate);
      ASSERT.ok(certificate.verify(certificate));
    });

    it('should generate a certificate with authorityKeyIdentifier extension', function() {
      var keys = {
        privateKey: PKI.privateKeyFromPem(_pem.privateKey),
        publicKey: PKI.publicKeyFromPem(_pem.publicKey)
      };
      var attrs = [{
        name: 'commonName',
        value: 'example.org'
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
      var cert = createCertificate({
        publicKey: keys.publicKey,
        signingKey: keys.privateKey,
        extensions: [{
          name: 'authorityKeyIdentifier',
          keyIdentifier: true,
          authorityCertIssuer: true,
          serialNumber: true
        }],
        serialNumber: '01',
        subject: attrs,
        issuer: attrs,
        isCA: true
      });

      // verify certificate encoding/parsing
      var pem = PKI.certificateToPem(cert);
      cert = PKI.certificateFromPem(pem);

      // verify authorityKeyIdentifier extension
      var index = findIndex(cert.extensions, {id: '2.5.29.35'});
      ASSERT.ok(index !== -1);
      var ext = cert.extensions[index];
      ASSERT.equal(ext.name, 'authorityKeyIdentifier');
      ASSERT.equal(ext.value, UTIL.hexToBytes(
        '3081888014f57563e0c75d6e9b03fafdb2fd72349f23030300a16da46b30693114' +
        '30120603550403130b6578616d706c652e6f7267310b3009060355040613025553' +
        '3111300f0603550408130856697267696e6961311330110603550407130a426c61' +
        '636b7362757267310d300b060355040a130454657374310d300b060355040b1304' +
        '54657374820101'));

      // verify certificate chain
      var caStore = PKI.createCaStore();
      caStore.addCertificate(cert);
      PKI.verifyCertificateChain(caStore, [cert], function(vfd, depth, chain) {
        ASSERT.equal(vfd, true);
        ASSERT.ok(cert.verifySubjectKeyIdentifier());
        return true;
      });
    });

    it('should generate a certificate with cRLDistributionPoints extension', function() {
      var keys = {
        privateKey: PKI.privateKeyFromPem(_pem.privateKey),
        publicKey: PKI.publicKeyFromPem(_pem.publicKey)
      };
      var attrs = [{
        name: 'commonName',
        value: 'example.org'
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
      var cert = createCertificate({
        publicKey: keys.publicKey,
        signingKey: keys.privateKey,
        extensions: [{
          id: '2.5.29.31',
          altNames: [{
            type: 6,
            value: 'https://test-organisation.com/test-organisation/crl/test_organisation_ca.crl.der'
          }]
        }],
        serialNumber: '01',
        subject: attrs,
        issuer: attrs,
        isCA: true
      });

      // verify certificate encoding/parsing
      var pem = PKI.certificateToPem(cert);
      cert = PKI.certificateFromPem(pem);

      // verify cRLDistributionPoints extension
      var index = findIndex(cert.extensions, {id: '2.5.29.31'});
      ASSERT.ok(index !== -1);
      var ext = cert.extensions[index];
      ASSERT.equal(ext.name, 'cRLDistributionPoints');
      ASSERT.equal(ext.value, UTIL.hexToBytes(
        '30583056a054a052865068747470733a2f2f746573742d6f7267616e6973617469' +
        '6f6e2e636f6d2f746573742d6f7267616e69736174696f6e2f63726c2f74657374' +
        '5f6f7267616e69736174696f6e5f63612e63726c2e646572'));

      // verify certificate chain
      var caStore = PKI.createCaStore();
      caStore.addCertificate(cert);
      PKI.verifyCertificateChain(caStore, [cert], function(vfd, depth, chain) {
        ASSERT.equal(vfd, true);
        ASSERT.ok(cert.verifySubjectKeyIdentifier());
        return true;
      });
    });

    it('should generate a certificate with registeredID names', function() {
      var keys = {
        privateKey: PKI.privateKeyFromPem(_pem.privateKey),
        publicKey: PKI.publicKeyFromPem(_pem.publicKey)
      };
      var attrs = [{name: 'commonName', value: 'example.org'}];
      // OIDs with multi-byte arcs, given as `oid` and as the older `value`
      var cert = createCertificate({
        publicKey: keys.publicKey,
        signingKey: keys.privateKey,
        extensions: [{
          name: 'subjectAltName',
          altNames: [
            {type: 8, oid: '1.2.840.113549.1.1.1'},
            {type: 8, value: '1.3.6.1.4.1.311'}
          ]
        }, {
          id: '2.5.29.31',
          altNames: [{type: 8, oid: '1.2.840.113549'}]
        }],
        serialNumber: '01',
        subject: attrs,
        issuer: attrs,
        isCA: true
      });

      var pem = PKI.certificateToPem(cert);
      cert = PKI.certificateFromPem(pem);

      var ext = cert.getExtension('subjectAltName');
      ASSERT.equal(ext.altNames.length, 2);
      ASSERT.equal(ext.altNames[0].type, 8);
      ASSERT.equal(ext.altNames[0].oid, '1.2.840.113549.1.1.1');
      ASSERT.equal(ext.altNames[1].type, 8);
      ASSERT.equal(ext.altNames[1].oid, '1.3.6.1.4.1.311');

      // [8] 1.2.840.113549 in DistributionPoint.distributionPoint.fullName
      ext = cert.getExtension({id: '2.5.29.31'});
      ASSERT.equal(ext.value, UTIL.hexToBytes(
        '300e300ca00aa00888062a864886f70d'));

      // a parsed name can be used to create a new certificate
      var parsed = cert.getExtension('subjectAltName').altNames;
      cert = createCertificate({
        publicKey: keys.publicKey,
        signingKey: keys.privateKey,
        extensions: [{name: 'subjectAltName', altNames: parsed}],
        serialNumber: '02',
        subject: attrs,
        issuer: attrs,
        isCA: true
      });
      cert = PKI.certificateFromPem(PKI.certificateToPem(cert));
      ASSERT.equal(cert.getExtension('subjectAltName').altNames[0].oid,
        '1.2.840.113549.1.1.1');
    });

    it('should generate a certificate with nsComment extension', function() {
      var keys = {
        privateKey: PKI.privateKeyFromPem(_pem.privateKey),
        publicKey: PKI.publicKeyFromPem(_pem.publicKey)
      };
      var attrs = [{
        name: 'commonName',
        value: 'example.org'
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
      var dummyTestStr = 'node-forge is awesome';
      var cert = createCertificate({
        publicKey: keys.publicKey,
        signingKey: keys.privateKey,
        extensions: [{
          name: 'nsComment',
          comment: dummyTestStr
        }],
        serialNumber: '01',
        subject: attrs,
        issuer: attrs,
        isCA: true
      });

      // verify certificate encoding/parsing
      var pem = PKI.certificateToPem(cert);
      cert = PKI.certificateFromPem(pem);

      // verify nsComment extension
      var index = findIndex(cert.extensions, {id: '2.16.840.1.113730.1.13'});
      ASSERT.ok(index !== -1);
      var ext = cert.extensions[index];
      ASSERT.equal(ASN1.fromDer(ext.value).value, dummyTestStr);

      // verify certificate chain
      var caStore = PKI.createCaStore();
      caStore.addCertificate(cert);
      PKI.verifyCertificateChain(caStore, [cert], function(vfd, depth, chain) {
        ASSERT.equal(vfd, true);
        ASSERT.ok(cert.verifySubjectKeyIdentifier());
        return true;
      });
    });

    it('should generate a certificate with postalCode attribute', function() {
      var keys = {
        privateKey: PKI.privateKeyFromPem(_pem.privateKey),
        publicKey: PKI.publicKeyFromPem(_pem.publicKey)
      };
      var attrs = [{
        name: 'commonName',
        value: 'example.org'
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
      }, {
        name: 'postalCode',
        value: '24060'
      }];
      var cert = createCertificate({
        publicKey: keys.publicKey,
        signingKey: keys.privateKey,
        serialNumber: '01',
        subject: attrs,
        issuer: attrs,
        isCA: true
      });

      var pem = PKI.certificateToPem(cert);
      cert = PKI.certificateFromPem(pem);
      var index = findIndex(cert.subject.attributes, {type: '2.5.4.17'});
      ASSERT.ok(index !== -1);
      var attribute = cert.subject.attributes[index];
      ASSERT.equal(attribute.name, 'postalCode');
      ASSERT.equal(attribute.value, '24060');
    });

    it('should generate a certificate with businessCategory attribute', function() {
      var keys = {
        privateKey: PKI.privateKeyFromPem(_pem.privateKey),
        publicKey: PKI.publicKeyFromPem(_pem.publicKey)
      };
      var attrs = [{
        name: 'commonName',
        value: 'example.org'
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
      }, {
        name: 'businessCategory',
        value: 'Test Organization'
      }];
      var cert = createCertificate({
        publicKey: keys.publicKey,
        signingKey: keys.privateKey,
        serialNumber: '01',
        subject: attrs,
        issuer: attrs,
        isCA: true
      });

      var pem = PKI.certificateToPem(cert);
      cert = PKI.certificateFromPem(pem);
      var index = findIndex(cert.subject.attributes, {type: '2.5.4.15'});
      ASSERT.ok(index !== -1);
      var attribute = cert.subject.attributes[index];
      ASSERT.equal(attribute.name, 'businessCategory');
      ASSERT.equal(attribute.value, 'Test Organization');
    });

    it('should generate a certificate with streetAddress attribute', function() {
      var keys = {
        privateKey: PKI.privateKeyFromPem(_pem.privateKey),
        publicKey: PKI.publicKeyFromPem(_pem.publicKey)
      };
      var attrs = [{
        name: 'commonName',
        value: 'example.org'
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
      }, {
        name: 'streetAddress',
        value: 'Test Avenue'
      }];
      var cert = createCertificate({
        publicKey: keys.publicKey,
        signingKey: keys.privateKey,
        serialNumber: '01',
        subject: attrs,
        issuer: attrs,
        isCA: true
      });

      var pem = PKI.certificateToPem(cert);
      cert = PKI.certificateFromPem(pem);
      var index = findIndex(cert.subject.attributes, {type: '2.5.4.9'});
      ASSERT.ok(index !== -1);
      var attribute = cert.subject.attributes[index];
      ASSERT.equal(attribute.name, 'streetAddress');
      ASSERT.equal(attribute.value, 'Test Avenue');
    });

     it('should generate a certificate with pseudonym attribute', function() {
      var keys = {
        privateKey: PKI.privateKeyFromPem(_pem.privateKey),
        publicKey: PKI.publicKeyFromPem(_pem.publicKey)
      };
      var attrs = [{
        name: 'commonName',
        value: 'example.org'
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
      }, {
        name: 'pseudonym',
        value: 'Satoshi Nakamato'
      }];
      var cert = createCertificate({
        publicKey: keys.publicKey,
        signingKey: keys.privateKey,
        serialNumber: '01',
        subject: attrs,
        issuer: attrs,
        isCA: true
      });

      var pem = PKI.certificateToPem(cert);
      cert = PKI.certificateFromPem(pem);
      var index = findIndex(cert.subject.attributes, {type: '2.5.4.65'});
      ASSERT.ok(index !== -1);
      var attribute = cert.subject.attributes[index];
      ASSERT.equal(attribute.name, 'pseudonym');
      ASSERT.equal(attribute.value, 'Satoshi Nakamato');
    });


    it('should generate a certificate with jurisdictionOfIncorporationStateOrProvinceName attribute', function() {
      var keys = {
        privateKey: PKI.privateKeyFromPem(_pem.privateKey),
        publicKey: PKI.publicKeyFromPem(_pem.publicKey)
      };
      var attrs = [{
        name: 'commonName',
        value: 'example.org'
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
      }, {
        name: 'jurisdictionOfIncorporationStateOrProvinceName',
        value: 'Delaware'
      }];
      var cert = createCertificate({
        publicKey: keys.publicKey,
        signingKey: keys.privateKey,
        serialNumber: '01',
        subject: attrs,
        issuer: attrs,
        isCA: true
      });

      var pem = PKI.certificateToPem(cert);
      cert = PKI.certificateFromPem(pem);
      var index = findIndex(cert.subject.attributes, {type: '1.3.6.1.4.1.311.60.2.1.2'});
      ASSERT.ok(index !== -1);
      var attribute = cert.subject.attributes[index];
      ASSERT.equal(attribute.name, 'jurisdictionOfIncorporationStateOrProvinceName');
      ASSERT.equal(attribute.value, 'Delaware');
    });

    it('should generate a certificate with jurisdictionOfIncorporationCountryName attribute', function() {
      var keys = {
        privateKey: PKI.privateKeyFromPem(_pem.privateKey),
        publicKey: PKI.publicKeyFromPem(_pem.publicKey)
      };
      var attrs = [{
        name: 'commonName',
        value: 'example.org'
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
      }, {
        name: 'jurisdictionOfIncorporationCountryName',
        value: 'US'
      }];
      var cert = createCertificate({
        publicKey: keys.publicKey,
        signingKey: keys.privateKey,
        serialNumber: '01',
        subject: attrs,
        issuer: attrs,
        isCA: true
      });

      var pem = PKI.certificateToPem(cert);
      cert = PKI.certificateFromPem(pem);
      var index = findIndex(cert.subject.attributes, {type: '1.3.6.1.4.1.311.60.2.1.3'});
      ASSERT.ok(index !== -1);
      var attribute = cert.subject.attributes[index];
      ASSERT.equal(attribute.name, 'jurisdictionOfIncorporationCountryName');
      ASSERT.equal(attribute.value, 'US');
    });

    it('should generate and verify a self-signed certificate', function() {
      var keys = {
        privateKey: PKI.privateKeyFromPem(_pem.privateKey),
        publicKey: PKI.publicKeyFromPem(_pem.publicKey)
      };
      var attrs = [{
        name: 'commonName',
        value: 'example.org'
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
      var cert = createCertificate({
        publicKey: keys.publicKey,
        signingKey: keys.privateKey,
        serialNumber: '01',
        subject: attrs,
        issuer: attrs,
        isCA: true
      });

      var pem = PKI.certificateToPem(cert);
      cert = PKI.certificateFromPem(pem);

      // verify certificate chain
      var caStore = PKI.createCaStore();
      caStore.addCertificate(cert);
      PKI.verifyCertificateChain(caStore, [cert], function(vfd, depth, chain) {
        ASSERT.equal(vfd, true);
        ASSERT.ok(cert.verifySubjectKeyIdentifier());
        return true;
      });
    });

    it('should generate a self-signed certificate after 2050', function() {
      var keys = {
        privateKey: PKI.privateKeyFromPem(_pem.privateKey),
        publicKey: PKI.publicKeyFromPem(_pem.publicKey)
      };
      var attrs = [{
        name: 'commonName',
        value: 'example.org'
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
      var notBefore = new Date('2050-02-02');
      var cert = createCertificate({
        publicKey: keys.publicKey,
        signingKey: keys.privateKey,
        serialNumber: '01',
        subject: attrs,
        issuer: attrs,
        isCA: true,
        notBefore: notBefore
      });

      var pem = PKI.certificateToPem(cert);
      cert = PKI.certificateFromPem(pem);

      var notAfter = new Date('2051-02-02');
      ASSERT.equal(cert.validity.notBefore.toString(), notBefore.toString());
      ASSERT.equal(cert.validity.notAfter.toString(), notAfter.toString());
    });

    it('should generate and fail to verify a self-signed certificate that is not in the CA store', function() {
      var keys = {
        privateKey: PKI.privateKeyFromPem(_pem.privateKey),
        publicKey: PKI.publicKeyFromPem(_pem.publicKey)
      };
      var attrs = [{
        name: 'commonName',
        value: 'example.org'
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
      var cert = createCertificate({
        publicKey: keys.publicKey,
        signingKey: keys.privateKey,
        serialNumber: '01',
        subject: attrs,
        issuer: attrs,
        isCA: true
      });

      var pem = PKI.certificateToPem(cert);
      cert = PKI.certificateFromPem(pem);

      // verify certificate chain
      var caStore = PKI.createCaStore();
      PKI.verifyCertificateChain(caStore, [cert], function(vfd, depth, chain) {
        ASSERT.equal(vfd, PKI.certificateError.unknown_ca);
        return true;
      });
    });

    it('should verify certificate chain ending with intermediate certificate from CA store', function() {
      var keys = {
        privateKey: PKI.privateKeyFromPem(_pem.privateKey),
        publicKey: PKI.publicKeyFromPem(_pem.publicKey)
      };
      var entity = [{
        name: 'commonName',
        value: 'example.org'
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
      var intermediate = [{
        name: 'commonName',
        value: 'intermediate'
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
      var root = [{
        name: 'commonName',
        value: 'root'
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

      var intermediateCert = createCertificate({
        publicKey: keys.publicKey,
        signingKey: keys.privateKey,
        serialNumber: '01',
        subject: intermediate,
        issuer: root,
        isCA: true
      });

      var entityCert = createCertificate({
        publicKey: keys.publicKey,
        signingKey: keys.privateKey,
        serialNumber: '01',
        subject: entity,
        issuer: intermediate,
        isCA: false
      });

      // verify certificate chain
      var caStore = PKI.createCaStore();
      caStore.addCertificate(intermediateCert);
      var chain = [entityCert, intermediateCert];
      PKI.verifyCertificateChain(caStore, chain, function(vfd, depth, chain) {
        ASSERT.equal(vfd, true);
        return true;
      });
    });

    it('should fail to verify certificate chain ending with non-CA intermediate certificate from CA store', function() {
      var keys = {
        privateKey: PKI.privateKeyFromPem(_pem.privateKey),
        publicKey: PKI.publicKeyFromPem(_pem.publicKey)
      };
      var entity = [{
        name: 'commonName',
        value: 'example.org'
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
      var intermediate = [{
        name: 'commonName',
        value: 'intermediate'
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
      var root = [{
        name: 'commonName',
        value: 'root'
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

      var intermediateCert = createCertificate({
        publicKey: keys.publicKey,
        signingKey: keys.privateKey,
        serialNumber: '01',
        subject: intermediate,
        issuer: root,
        isCA: false
      });

      var entityCert = createCertificate({
        publicKey: keys.publicKey,
        signingKey: keys.privateKey,
        serialNumber: '01',
        subject: entity,
        issuer: intermediate,
        isCA: false
      });

      // verify certificate chain
      var caStore = PKI.createCaStore();
      caStore.addCertificate(intermediateCert);
      var chain = [entityCert, intermediateCert];
      PKI.verifyCertificateChain(caStore, chain, function(vfd, depth, chain) {
        if(depth === 0) {
          ASSERT.equal(vfd, true);
        } else {
          ASSERT.equal(vfd, PKI.certificateError.bad_certificate);
        }
        return true;
      });
    });

    it('should verify based on a custom specified validity date', function() {
      var keys = {
        privateKey: PKI.privateKeyFromPem(_pem.privateKey),
        publicKey: PKI.publicKeyFromPem(_pem.publicKey)
      };

      var attrs = [{
        name: 'commonName',
        value: 'example.org'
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

      var cert = createCertificate({
        publicKey: keys.publicKey,
        signingKey: keys.privateKey,
        extensions: [{
          name: 'authorityKeyIdentifier',
          keyIdentifier: true,
          authorityCertIssuer: true,
          serialNumber: true
        }],
        serialNumber: '01',
        subject: attrs,
        issuer: attrs,
        isCA: true
      });
      var caStore = PKI.createCaStore();
      caStore.addCertificate(cert);

      var verifyDate = new Date();
      PKI.verifyCertificateChain(caStore, [cert], {
        validityCheckDate: verifyDate,
        verify: function(vfd, depth, chain) {
          ASSERT.equal(vfd, true);
          return true;
        }
      });

      verifyDate = new Date();
      verifyDate.setFullYear(verifyDate.getFullYear() + 2);
      PKI.verifyCertificateChain(caStore, [cert], {
        validityCheckDate: verifyDate,
        verify: function(vfd, depth, chain) {
          ASSERT.equal(vfd, 'forge.pki.CertificateExpired');
          return true;
        }
      });

      verifyDate = new Date();
      verifyDate.setFullYear(verifyDate.getFullYear() - 1);
      PKI.verifyCertificateChain(caStore, [cert], {
        validityCheckDate: verifyDate,
        verify: function(vfd, depth, chain) {
          ASSERT.equal(vfd, 'forge.pki.CertificateExpired');
          return true;
        }
      });
    });

    it('should not verify the validity period if null is passed as validityCheckDate', function() {
      var keys = {
        privateKey: PKI.privateKeyFromPem(_pem.privateKey),
        publicKey: PKI.publicKeyFromPem(_pem.publicKey)
      };

      var attrs = [{
        name: 'commonName',
        value: 'example.org'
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

      var pastDate = new Date();
      pastDate.setFullYear(pastDate.getFullYear() - 1);

      var cert = createCertificate({
        publicKey: keys.publicKey,
        signingKey: keys.privateKey,
        extensions: [{
          name: 'authorityKeyIdentifier',
          keyIdentifier: true,
          authorityCertIssuer: true,
          serialNumber: true
        }],
        serialNumber: '01',
        subject: attrs,
        issuer: attrs,
        isCA: true,
        notBefore: pastDate,
        notAfter: pastDate
      });
      var caStore = PKI.createCaStore();
      caStore.addCertificate(cert);

      PKI.verifyCertificateChain(caStore, [cert], {
        verify: function(vfd, depth, chain) {
          ASSERT.equal(vfd, 'forge.pki.CertificateExpired');
          return true;
        }
      });

      PKI.verifyCertificateChain(caStore, [cert], {
        validityCheckDate: null,
        verify: function(vfd, depth, chain) {
          ASSERT.equal(vfd, true);
          return true;
        }
      });
    });

    it('should verify certificate with sha1WithRSAEncryption signature', function() {
      var certPem = '-----BEGIN CERTIFICATE-----\r\n' +
        'MIIDZDCCAs2gAwIBAgIKQ8fjjgAAAABh3jANBgkqhkiG9w0BAQUFADBGMQswCQYD\r\n' +
        'VQQGEwJVUzETMBEGA1UEChMKR29vZ2xlIEluYzEiMCAGA1UEAxMZR29vZ2xlIElu\r\n' +
        'dGVybmV0IEF1dGhvcml0eTAeFw0xMjA2MjcxMzU5MTZaFw0xMzA2MDcxOTQzMjda\r\n' +
        'MGcxCzAJBgNVBAYTAlVTMRMwEQYDVQQIEwpDYWxpZm9ybmlhMRYwFAYDVQQHEw1N\r\n' +
        'b3VudGFpbiBWaWV3MRMwEQYDVQQKEwpHb29nbGUgSW5jMRYwFAYDVQQDEw13d3cu\r\n' +
        'Z29vZ2xlLmRlMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCw2Hw3vNy5QMSd\r\n' +
        '0/iMCS8lwZk9lnEk2NmrJt6vGJfRGlBprtHp5lpMFMoi+x8m8EwGVxXHGp7hLyN/\r\n' +
        'gXuUjL7/DY9fxxx9l77D+sDZz7jfUfWmhS03Ra1FbT6myF8miVZFChJ8XgWzioJY\r\n' +
        'gyNdRUC9149yrXdPWrSmSVaT0+tUCwIDAQABo4IBNjCCATIwHQYDVR0lBBYwFAYI\r\n' +
        'KwYBBQUHAwEGCCsGAQUFBwMCMB0GA1UdDgQWBBTiQGhrO3785rMPIKZ/zQEl5RyS\r\n' +
        '0TAfBgNVHSMEGDAWgBS/wDDr9UMRPme6npH7/Gra42sSJDBbBgNVHR8EVDBSMFCg\r\n' +
        'TqBMhkpodHRwOi8vd3d3LmdzdGF0aWMuY29tL0dvb2dsZUludGVybmV0QXV0aG9y\r\n' +
        'aXR5L0dvb2dsZUludGVybmV0QXV0aG9yaXR5LmNybDBmBggrBgEFBQcBAQRaMFgw\r\n' +
        'VgYIKwYBBQUHMAKGSmh0dHA6Ly93d3cuZ3N0YXRpYy5jb20vR29vZ2xlSW50ZXJu\r\n' +
        'ZXRBdXRob3JpdHkvR29vZ2xlSW50ZXJuZXRBdXRob3JpdHkuY3J0MAwGA1UdEwEB\r\n' +
        '/wQCMAAwDQYJKoZIhvcNAQEFBQADgYEAVJ0qt/MBvHEPuWHeH51756qy+lBNygLA\r\n' +
        'Xp5Gq+xHUTOzRty61BR05zv142hYAGWvpvnEOJ/DI7V3QlXK8a6dQ+du97obQJJx\r\n' +
        '7ekqtfxVzmlSb23halYSoXmWgP8Tq0VUDsgsSLE7fS8JuO1soXUVKj1/6w189HL6\r\n' +
        'LsngXwZSuL0=\r\n' +
        '-----END CERTIFICATE-----\r\n';
      var issuerPem = '-----BEGIN CERTIFICATE-----\r\n' +
        'MIICsDCCAhmgAwIBAgIDC2dxMA0GCSqGSIb3DQEBBQUAME4xCzAJBgNVBAYTAlVT\r\n' +
        'MRAwDgYDVQQKEwdFcXVpZmF4MS0wKwYDVQQLEyRFcXVpZmF4IFNlY3VyZSBDZXJ0\r\n' +
        'aWZpY2F0ZSBBdXRob3JpdHkwHhcNMDkwNjA4MjA0MzI3WhcNMTMwNjA3MTk0MzI3\r\n' +
        'WjBGMQswCQYDVQQGEwJVUzETMBEGA1UEChMKR29vZ2xlIEluYzEiMCAGA1UEAxMZ\r\n' +
        'R29vZ2xlIEludGVybmV0IEF1dGhvcml0eTCBnzANBgkqhkiG9w0BAQEFAAOBjQAw\r\n' +
        'gYkCgYEAye23pIucV+eEPkB9hPSP0XFjU5nneXQUr0SZMyCSjXvlKAy6rWxJfoNf\r\n' +
        'NFlOCnowzdDXxFdF7dWq1nMmzq0yE7jXDx07393cCDaob1FEm8rWIFJztyaHNWrb\r\n' +
        'qeXUWaUr/GcZOfqTGBhs3t0lig4zFEfC7wFQeeT9adGnwKziV28CAwEAAaOBozCB\r\n' +
        'oDAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFL/AMOv1QxE+Z7qekfv8atrjaxIk\r\n' +
        'MB8GA1UdIwQYMBaAFEjmaPkr0rKV10fYIyAQTzOYkJ/UMBIGA1UdEwEB/wQIMAYB\r\n' +
        'Af8CAQAwOgYDVR0fBDMwMTAvoC2gK4YpaHR0cDovL2NybC5nZW90cnVzdC5jb20v\r\n' +
        'Y3Jscy9zZWN1cmVjYS5jcmwwDQYJKoZIhvcNAQEFBQADgYEAuIojxkiWsRF8YHde\r\n' +
        'BZqrocb6ghwYB8TrgbCoZutJqOkM0ymt9e8kTP3kS8p/XmOrmSfLnzYhLLkQYGfN\r\n' +
        '0rTw8Ktx5YtaiScRhKqOv5nwnQkhClIZmloJ0pC3+gz4fniisIWvXEyZ2VxVKfml\r\n' +
        'UUIuOss4jHg7y/j7lYe8vJD5UDI=\r\n' +
        '-----END CERTIFICATE-----\r\n';
      var cert = PKI.certificateFromPem(certPem, true);
      var issuer = PKI.certificateFromPem(issuerPem);
      ASSERT.ok(issuer.verify(cert));
    });

    it('should calculate a certificate subject and issuer hash', function() {
      var certPem = '-----BEGIN CERTIFICATE-----\r\n' +
        'MIIDZDCCAs2gAwIBAgIKQ8fjjgAAAABh3jANBgkqhkiG9w0BAQUFADBGMQswCQYD\r\n' +
        'VQQGEwJVUzETMBEGA1UEChMKR29vZ2xlIEluYzEiMCAGA1UEAxMZR29vZ2xlIElu\r\n' +
        'dGVybmV0IEF1dGhvcml0eTAeFw0xMjA2MjcxMzU5MTZaFw0xMzA2MDcxOTQzMjda\r\n' +
        'MGcxCzAJBgNVBAYTAlVTMRMwEQYDVQQIEwpDYWxpZm9ybmlhMRYwFAYDVQQHEw1N\r\n' +
        'b3VudGFpbiBWaWV3MRMwEQYDVQQKEwpHb29nbGUgSW5jMRYwFAYDVQQDEw13d3cu\r\n' +
        'Z29vZ2xlLmRlMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCw2Hw3vNy5QMSd\r\n' +
        '0/iMCS8lwZk9lnEk2NmrJt6vGJfRGlBprtHp5lpMFMoi+x8m8EwGVxXHGp7hLyN/\r\n' +
        'gXuUjL7/DY9fxxx9l77D+sDZz7jfUfWmhS03Ra1FbT6myF8miVZFChJ8XgWzioJY\r\n' +
        'gyNdRUC9149yrXdPWrSmSVaT0+tUCwIDAQABo4IBNjCCATIwHQYDVR0lBBYwFAYI\r\n' +
        'KwYBBQUHAwEGCCsGAQUFBwMCMB0GA1UdDgQWBBTiQGhrO3785rMPIKZ/zQEl5RyS\r\n' +
        '0TAfBgNVHSMEGDAWgBS/wDDr9UMRPme6npH7/Gra42sSJDBbBgNVHR8EVDBSMFCg\r\n' +
        'TqBMhkpodHRwOi8vd3d3LmdzdGF0aWMuY29tL0dvb2dsZUludGVybmV0QXV0aG9y\r\n' +
        'aXR5L0dvb2dsZUludGVybmV0QXV0aG9yaXR5LmNybDBmBggrBgEFBQcBAQRaMFgw\r\n' +
        'VgYIKwYBBQUHMAKGSmh0dHA6Ly93d3cuZ3N0YXRpYy5jb20vR29vZ2xlSW50ZXJu\r\n' +
        'ZXRBdXRob3JpdHkvR29vZ2xlSW50ZXJuZXRBdXRob3JpdHkuY3J0MAwGA1UdEwEB\r\n' +
        '/wQCMAAwDQYJKoZIhvcNAQEFBQADgYEAVJ0qt/MBvHEPuWHeH51756qy+lBNygLA\r\n' +
        'Xp5Gq+xHUTOzRty61BR05zv142hYAGWvpvnEOJ/DI7V3QlXK8a6dQ+du97obQJJx\r\n' +
        '7ekqtfxVzmlSb23halYSoXmWgP8Tq0VUDsgsSLE7fS8JuO1soXUVKj1/6w189HL6\r\n' +
        'LsngXwZSuL0=\r\n' +
        '-----END CERTIFICATE-----\r\n';
      var issuerPem = '-----BEGIN CERTIFICATE-----\r\n' +
        'MIICsDCCAhmgAwIBAgIDC2dxMA0GCSqGSIb3DQEBBQUAME4xCzAJBgNVBAYTAlVT\r\n' +
        'MRAwDgYDVQQKEwdFcXVpZmF4MS0wKwYDVQQLEyRFcXVpZmF4IFNlY3VyZSBDZXJ0\r\n' +
        'aWZpY2F0ZSBBdXRob3JpdHkwHhcNMDkwNjA4MjA0MzI3WhcNMTMwNjA3MTk0MzI3\r\n' +
        'WjBGMQswCQYDVQQGEwJVUzETMBEGA1UEChMKR29vZ2xlIEluYzEiMCAGA1UEAxMZ\r\n' +
        'R29vZ2xlIEludGVybmV0IEF1dGhvcml0eTCBnzANBgkqhkiG9w0BAQEFAAOBjQAw\r\n' +
        'gYkCgYEAye23pIucV+eEPkB9hPSP0XFjU5nneXQUr0SZMyCSjXvlKAy6rWxJfoNf\r\n' +
        'NFlOCnowzdDXxFdF7dWq1nMmzq0yE7jXDx07393cCDaob1FEm8rWIFJztyaHNWrb\r\n' +
        'qeXUWaUr/GcZOfqTGBhs3t0lig4zFEfC7wFQeeT9adGnwKziV28CAwEAAaOBozCB\r\n' +
        'oDAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFL/AMOv1QxE+Z7qekfv8atrjaxIk\r\n' +
        'MB8GA1UdIwQYMBaAFEjmaPkr0rKV10fYIyAQTzOYkJ/UMBIGA1UdEwEB/wQIMAYB\r\n' +
        'Af8CAQAwOgYDVR0fBDMwMTAvoC2gK4YpaHR0cDovL2NybC5nZW90cnVzdC5jb20v\r\n' +
        'Y3Jscy9zZWN1cmVjYS5jcmwwDQYJKoZIhvcNAQEFBQADgYEAuIojxkiWsRF8YHde\r\n' +
        'BZqrocb6ghwYB8TrgbCoZutJqOkM0ymt9e8kTP3kS8p/XmOrmSfLnzYhLLkQYGfN\r\n' +
        '0rTw8Ktx5YtaiScRhKqOv5nwnQkhClIZmloJ0pC3+gz4fniisIWvXEyZ2VxVKfml\r\n' +
        'UUIuOss4jHg7y/j7lYe8vJD5UDI=\r\n' +
        '-----END CERTIFICATE-----\r\n';
      var cert = PKI.certificateFromPem(certPem, true);
      var issuer = PKI.certificateFromPem(issuerPem);
      ASSERT.strictEqual(issuer.subject.hash, 'd43b6713ab1a8679f0b70e169e9df889ed387a4b');
      ASSERT.strictEqual(cert.subject.hash, 'fd90a93e35c96cd6959f45ec60ca76faa4ce8926');
      ASSERT.strictEqual(cert.issuer.hash, 'd43b6713ab1a8679f0b70e169e9df889ed387a4b');
    });

    it('should verify certificate with sha1WithRSASignature signature', function() {
      var certPem = '-----BEGIN CERTIFICATE-----\r\n' +
        'MIIBwjCCAS+gAwIBAgIQj2d4hVEz0L1DYFVhA9CxCzAJBgUrDgMCHQUAMA8xDTAL\r\n' +
        'BgNVBAMTBFZQUzEwHhcNMDcwODE4MDkyODUzWhcNMDgwODE3MDkyODUzWjAPMQ0w\r\n' +
        'CwYDVQQDEwRWUFMxMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDaqKn40uaU\r\n' +
        'DbFL1NXXZ8/b4ZqDJ6eSI5lysMZHfZDs60G3ocbNKofBvURIutabrFuBCB2S5f/z\r\n' +
        'ICan0LR4uFpGuZ2I/PuVaU8X5fT8gBh7L636cWzHPPScYts00OyywEq381UB7XwX\r\n' +
        'YuWpM5kUW5rkbq1JV3ystTR/4YnLl48YtQIDAQABoycwJTATBgNVHSUEDDAKBggr\r\n' +
        'BgEFBQcDATAOBgNVHQ8EBwMFALAAAAAwCQYFKw4DAh0FAAOBgQBuUrU+J2Z5WKcO\r\n' +
        'VNjJHFUKo8qpbn8jKQZDl2nvVaXCTXQZblz/qxOm4FaGGzJ/m3GybVZNVfdyHg+U\r\n' +
        'lmDpFpOITkvcyNc3xjJCf2GVBo/VvdtVt7Myq0IQtAi/CXRK22BRNhSt9uu2EcRu\r\n' +
        'HIXdFWHEzi6eD4PpNw/0X3ID6Gxk4A==\r\n' +
        '-----END CERTIFICATE-----\r\n';
      var cert = PKI.certificateFromPem(certPem, true);
      ASSERT.equal(cert.signatureOid, PKI.oids['sha1WithRSASignature']);
      ASSERT.equal(cert.md.algorithm, 'sha1');
    });

    it('should verify certificate with sha256WithRSAEncryption signature', function() {
      var certPem = '-----BEGIN CERTIFICATE-----\r\n' +
        'MIIDuzCCAqOgAwIBAgIEO5vZjDANBgkqhkiG9w0BAQsFADBGMQswCQYDVQQGEwJE\r\n' +
        'RTEPMA0GA1UEChMGRWxzdGVyMQswCQYDVQQLEwJDQTEZMBcGA1UEAxMQRWxzdGVy\r\n' +
        'U29mdFRlc3RDQTAeFw0xMDA5MTUwNTM4MjRaFw0xMzA5MTUwNTM4MjRaMCsxFDAS\r\n' +
        'BgNVBAUTCzEwMDIzMTQ5OTRDMRMwEQYDVQQDEwoxMDAyMzE0OTk0MIGfMA0GCSqG\r\n' +
        'SIb3DQEBAQUAA4GNADCBiQKBgQCLPqjbwjsugzw6+qwwm/pdzDwk7ASIsBYJ17GT\r\n' +
        'qyT0zCnYmdDDGWsYc+xxFVVIi8xBt6Mlq8Rwj+02UJhY9qm6zRA9MqFZC3ih+HoW\r\n' +
        'xq7H8N2d10N0rX6h5PSjkF5fU5ugncZmppsRGJ9DNXgwjpf/CsH2rqThUzK4xfrq\r\n' +
        'jpDS/wIDAQABo4IBTjCCAUowDgYDVR0PAQH/BAQDAgUgMAwGA1UdEwEB/wQCMAAw\r\n' +
        'HQYDVR0OBBYEFF1h7H37OQivS57GD8+nK6VsgMPTMIGXBgNVHR8EgY8wgYwwgYmg\r\n' +
        'gYaggYOGgYBsZGFwOi8vMTkyLjE2OC42LjI0OjM4OS9sJTNkQ0ElMjBaZXJ0aWZp\r\n' +
        'a2F0ZSxvdSUzZENBLGNuJTNkRWxzdGVyU29mdFRlc3RDQSxkYyUzZHdpZXNlbCxk\r\n' +
        'YyUzZGVsc3RlcixkYyUzZGRlPz9iYXNlPyhvYmplY3RDbGFzcz0qKTBxBgNVHSME\r\n' +
        'ajBogBRBILMYmlZu//pj3wjDe2UPkq7jk6FKpEgwRjELMAkGA1UEBhMCREUxDzAN\r\n' +
        'BgNVBAoTBkVsc3RlcjEPMA0GA1UECxMGUm9vdENBMRUwEwYDVQQDEwxFbHN0ZXJS\r\n' +
        'b290Q0GCBDuayikwDQYJKoZIhvcNAQELBQADggEBAK8Z1+/VNyU5w/EiyhFH5aRE\r\n' +
        'Mzxo0DahqKEm4pW5haBgKubJwZGs+CrBZR70TPbZGgJd36eyMgeXb/06lBnxewii\r\n' +
        'I/aY6wMTviQTpqFnz5m0Le8UhH+hY1bqNG/vf6J+1gbOSrZyhAUV+MDJbL/OkzX4\r\n' +
        'voVAfUBqSODod0f5wCW2RhvBmB9E62baP6qizdxyPA4iV16H4C0etd/7coLX6NZC\r\n' +
        'oz3Yu0IRTQCH+YrpfIbxGb0grNhtCTfFpa287fuzu8mIEvLNr8GibhBXmQg7iJ+y\r\n' +
        'q0VIyZLY8k6jEPrUB5Iv5ouSR19Dda/2+xJPlT/bosuNcErEuk/yKAHWAzwm1wQ=\r\n' +
        '-----END CERTIFICATE-----\r\n';
      var issuerPem = '-----BEGIN CERTIFICATE-----\r\n' +
        'MIIESjCCAzKgAwIBAgIEO5rKKTANBgkqhkiG9w0BAQsFADBGMQswCQYDVQQGEwJE\r\n' +
        'RTEPMA0GA1UEChMGRWxzdGVyMQ8wDQYDVQQLEwZSb290Q0ExFTATBgNVBAMTDEVs\r\n' +
        'c3RlclJvb3RDQTAeFw0wOTA3MjgwODE5MTFaFw0xNDA3MjgwODE5MTFaMEYxCzAJ\r\n' +
        'BgNVBAYTAkRFMQ8wDQYDVQQKEwZFbHN0ZXIxCzAJBgNVBAsTAkNBMRkwFwYDVQQD\r\n' +
        'ExBFbHN0ZXJTb2Z0VGVzdENBMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC\r\n' +
        'AQEAv5uoKLnxXQe75iqwqgyt3H6MDAx/wvUVs26+2+yHpEUb/2gA3L8E+NChSb9E\r\n' +
        'aNgxxoac3Yhvxzq2mPpih3vkY7Xw512Tm8l/OPbT8kbmBJmYZneFALXHytAIZiEf\r\n' +
        'e0ZYNKAlClFIgNP5bE9UjTqVEEoSiUhpTubM6c5xEYVznnwPBoYQ0ari7RTDYnME\r\n' +
        'HK4vMfoeBeWHYPiEygNHnGUG8d3merRC/lQASUtL6ikmLWKCKHfyit5ACzPNKAtw\r\n' +
        'IzHAzD5ek0BpcUTci8hUsKz2ZvmoZcjPyj63veQuMYS5cTMgr3bfz9uz1xuoEDsb\r\n' +
        'Sv9rQX9Iw3N7yMpxTDJTqGKhYwIDAQABo4IBPjCCATowDgYDVR0PAQH/BAQDAgEG\r\n' +
        'MBIGA1UdEwEB/wQIMAYBAf8CAQAwHQYDVR0OBBYEFEEgsxiaVm7/+mPfCMN7ZQ+S\r\n' +
        'ruOTMIGXBgNVHR8EgY8wgYwwgYmggYaggYOGgYBsZGFwOi8vMTkyLjE2OC42LjI0\r\n' +
        'OjM4OS9sJTNkQ0ElMjBaZXJ0aWZpa2F0ZSxvdSUzZFJvb3RDQSxjbiUzZEVsc3Rl\r\n' +
        'clJvb3RDQSxkYyUzZHdpZXNlbCxkYyUzZGVsc3RlcixkYyUzZGRlPz9iYXNlPyhv\r\n' +
        'YmplY3RDbGFzcz0qKTBbBgNVHSMEVDBSoUqkSDBGMQswCQYDVQQGEwJERTEPMA0G\r\n' +
        'A1UEChMGRWxzdGVyMQ8wDQYDVQQLEwZSb290Q0ExFTATBgNVBAMTDEVsc3RlclJv\r\n' +
        'b3RDQYIEO5rKADANBgkqhkiG9w0BAQsFAAOCAQEAFauDnfHSbgRmbFkpQUXM5wKi\r\n' +
        'K5STAaVps201iAjacX5EsOs5L37VUMoT9G2DAE8Z6B1pIiR3zcd3UpiHnFlUTC0f\r\n' +
        'ZdOCXzDkOfziKY/RzuUsLNFUhBizCIA0+XcKgm3dSA5ex8fChLJddSYheSLuPua7\r\n' +
        'iNMuzaU2YnevbMwpdEsl55Qr/uzcc0YM/mCuM4vsNFyFml91SQyPPmdR3VvGOoGl\r\n' +
        'qS1R0HSoPJUvr0N0kARwD7kO3ikcJ6FxBCsgVLZHGJC+q8PQNZmVMbfgjH4nAyP8\r\n' +
        'u7Qe03v2WLW0UgKu2g0UcQXWXbovktpZoK0fUOwv3bqsZ0K1IjVvMKG8OysUvA==\r\n' +
        '-----END CERTIFICATE-----\r\n';
      var cert = PKI.certificateFromPem(certPem, true);
      var issuer = PKI.certificateFromPem(issuerPem);
      ASSERT.ok(issuer.verify(cert));
    });

    it('should import certificate with sha256 RSASSA-PSS signature', function() {
      var certPem = '-----BEGIN CERTIFICATE-----\r\n' +
        'MIIERzCCAvugAwIBAgIEO50CcjBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQC\r\n' +
        'AQUAoRwwGgYJKoZIhvcNAQEIMA0GCWCGSAFlAwQCAQUAogMCASAwRjELMAkGA1UE\r\n' +
        'BhMCREUxDzANBgNVBAoTBkVsc3RlcjELMAkGA1UECxMCQ0ExGTAXBgNVBAMTEEVs\r\n' +
        'c3RlclNvZnRUZXN0Q0EwHhcNMTEwNzI4MTIxMzU3WhcNMTQwNzI4MTIxMzU3WjAr\r\n' +
        'MRQwEgYDVQQFEwsxMDAyNzUzMzI1QzETMBEGA1UEAxMKMTAwMjc1MzMyNTCCASIw\r\n' +
        'DQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALHCogo7LVUkxWsMIc/0jgH2PCLt\r\n' +
        'ukbATPehxWBG1XUPrz53lWgFJzlZaKLlLVVnXrfULaifuOKlZP6SM1JQlL1JuYgY\r\n' +
        'AdgZyHjderNIk5NsSTmefwonSn/ukri5IRTH420oHtSjxk6+/DXlWnQy5OzTN6Bq\r\n' +
        'jVJo8L+TTmf2jWuEam5cWa+YVP2k3tIqX5yMUDFjKO4znHdtIkHnBE0Kx03rWQRB\r\n' +
        'TSYWDgDm2gttdOs9JVeuW0nnwQj27uo9gOR0iyaUjVrKLZ95p6zpXhM4uMSVRNeo\r\n' +
        'LqkdqP2n+4pDXZVqLNgjkHQUS/xq9Q/kYgT2J7wkGfYxP9to7TG7vra1eOECAwEA\r\n' +
        'AaOB7zCB7DAOBgNVHQ8BAf8EBAMCBSAwDAYDVR0TAQH/BAIwADAdBgNVHQ4EFgQU\r\n' +
        'NDJ2BZIk6ukLqkdmttH12bu2leswOgYDVR0fBDMwMTAvoC2gK4YpaHR0cDovL2Ny\r\n' +
        'bC5lbHN0ZXIuZGUvRWxzdGVyU29mdFRlc3RDQS5jcmwwcQYDVR0jBGowaIAU1R9A\r\n' +
        'HmpdzaxK3v+ihQsEpAFgzOKhSqRIMEYxCzAJBgNVBAYTAkRFMQ8wDQYDVQQKEwZF\r\n' +
        'bHN0ZXIxDzANBgNVBAsTBlJvb3RDQTEVMBMGA1UEAxMMRWxzdGVyUm9vdENBggQ7\r\n' +
        'msqPMEEGCSqGSIb3DQEBCjA0oA8wDQYJYIZIAWUDBAIBBQChHDAaBgkqhkiG9w0B\r\n' +
        'AQgwDQYJYIZIAWUDBAIBBQCiAwIBIAOCAQEAJBYNRZpe+z3yPPLV539Yci6OfjVg\r\n' +
        'vs1e3rvSvcpFaqRJ8vZ8WNx3uuRQZ6B4Z3YEc00UJAOl3wU6KhamyryK2YvCrPg+\r\n' +
        'TS5QDXNaO2z/rAnY1wWSlwBPlhqpMRrNv9cRXBcgK5YxprjytCVYN0UHdintgYxG\r\n' +
        'fg7QYiFb00UXxAza1AFrpG+RqySFfO1scmu4kgpeb6A3USnQ0r6rZz6dt6NqgZZ6\r\n' +
        'oUpDOCvnS9XSOWuvJirV8hIU0KAagguTbwfTqt9nt0wDlwZpemsJZ4Vvnvy8d9Jf\r\n' +
        'zA68EWHbZLr2QP9hb3sHCWJgplMsTJnUwRfi2hf5KNtP8Xg5DSLMfTEbhw==\r\n' +
        '-----END CERTIFICATE-----\r\n';
      var cert = PKI.certificateFromPem(certPem, true);

      ASSERT.equal(cert.signatureOid, PKI.oids['RSASSA-PSS']);
      ASSERT.equal(cert.signatureParameters.hash.algorithmOid, PKI.oids['sha256']);
      ASSERT.equal(cert.signatureParameters.mgf.algorithmOid, PKI.oids['mgf1']);
      ASSERT.equal(cert.signatureParameters.mgf.hash.algorithmOid, PKI.oids['sha256']);
      ASSERT.equal(cert.siginfo.algorithmOid, PKI.oids['RSASSA-PSS']);
      ASSERT.equal(cert.siginfo.parameters.hash.algorithmOid, PKI.oids['sha256']);
      ASSERT.equal(cert.siginfo.parameters.mgf.algorithmOid, PKI.oids['mgf1']);
      ASSERT.equal(cert.siginfo.parameters.mgf.hash.algorithmOid, PKI.oids['sha256']);
    });

    it('should export certificate with sha256 RSASSA-PSS signature', function() {
      var certPem = '-----BEGIN CERTIFICATE-----\r\n' +
        'MIIERzCCAvugAwIBAgIEO50CcjBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQC\r\n' +
        'AQUAoRwwGgYJKoZIhvcNAQEIMA0GCWCGSAFlAwQCAQUAogMCASAwRjELMAkGA1UE\r\n' +
        'BhMCREUxDzANBgNVBAoTBkVsc3RlcjELMAkGA1UECxMCQ0ExGTAXBgNVBAMTEEVs\r\n' +
        'c3RlclNvZnRUZXN0Q0EwHhcNMTEwNzI4MTIxMzU3WhcNMTQwNzI4MTIxMzU3WjAr\r\n' +
        'MRQwEgYDVQQFEwsxMDAyNzUzMzI1QzETMBEGA1UEAxMKMTAwMjc1MzMyNTCCASIw\r\n' +
        'DQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALHCogo7LVUkxWsMIc/0jgH2PCLt\r\n' +
        'ukbATPehxWBG1XUPrz53lWgFJzlZaKLlLVVnXrfULaifuOKlZP6SM1JQlL1JuYgY\r\n' +
        'AdgZyHjderNIk5NsSTmefwonSn/ukri5IRTH420oHtSjxk6+/DXlWnQy5OzTN6Bq\r\n' +
        'jVJo8L+TTmf2jWuEam5cWa+YVP2k3tIqX5yMUDFjKO4znHdtIkHnBE0Kx03rWQRB\r\n' +
        'TSYWDgDm2gttdOs9JVeuW0nnwQj27uo9gOR0iyaUjVrKLZ95p6zpXhM4uMSVRNeo\r\n' +
        'LqkdqP2n+4pDXZVqLNgjkHQUS/xq9Q/kYgT2J7wkGfYxP9to7TG7vra1eOECAwEA\r\n' +
        'AaOB7zCB7DAOBgNVHQ8BAf8EBAMCBSAwDAYDVR0TAQH/BAIwADAdBgNVHQ4EFgQU\r\n' +
        'NDJ2BZIk6ukLqkdmttH12bu2leswOgYDVR0fBDMwMTAvoC2gK4YpaHR0cDovL2Ny\r\n' +
        'bC5lbHN0ZXIuZGUvRWxzdGVyU29mdFRlc3RDQS5jcmwwcQYDVR0jBGowaIAU1R9A\r\n' +
        'HmpdzaxK3v+ihQsEpAFgzOKhSqRIMEYxCzAJBgNVBAYTAkRFMQ8wDQYDVQQKEwZF\r\n' +
        'bHN0ZXIxDzANBgNVBAsTBlJvb3RDQTEVMBMGA1UEAxMMRWxzdGVyUm9vdENBggQ7\r\n' +
        'msqPMEEGCSqGSIb3DQEBCjA0oA8wDQYJYIZIAWUDBAIBBQChHDAaBgkqhkiG9w0B\r\n' +
        'AQgwDQYJYIZIAWUDBAIBBQCiAwIBIAOCAQEAJBYNRZpe+z3yPPLV539Yci6OfjVg\r\n' +
        'vs1e3rvSvcpFaqRJ8vZ8WNx3uuRQZ6B4Z3YEc00UJAOl3wU6KhamyryK2YvCrPg+\r\n' +
        'TS5QDXNaO2z/rAnY1wWSlwBPlhqpMRrNv9cRXBcgK5YxprjytCVYN0UHdintgYxG\r\n' +
        'fg7QYiFb00UXxAza1AFrpG+RqySFfO1scmu4kgpeb6A3USnQ0r6rZz6dt6NqgZZ6\r\n' +
        'oUpDOCvnS9XSOWuvJirV8hIU0KAagguTbwfTqt9nt0wDlwZpemsJZ4Vvnvy8d9Jf\r\n' +
        'zA68EWHbZLr2QP9hb3sHCWJgplMsTJnUwRfi2hf5KNtP8Xg5DSLMfTEbhw==\r\n' +
        '-----END CERTIFICATE-----\r\n';
      var cert = PKI.certificateFromPem(certPem, true);
      ASSERT.equal(PKI.certificateToPem(cert), certPem);
    });

    it('should verify certificate with sha256 RSASSA-PSS signature', function() {
      var certPem = '-----BEGIN CERTIFICATE-----\r\n' +
        'MIIERzCCAvugAwIBAgIEO50CcjBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQC\r\n' +
        'AQUAoRwwGgYJKoZIhvcNAQEIMA0GCWCGSAFlAwQCAQUAogMCASAwRjELMAkGA1UE\r\n' +
        'BhMCREUxDzANBgNVBAoTBkVsc3RlcjELMAkGA1UECxMCQ0ExGTAXBgNVBAMTEEVs\r\n' +
        'c3RlclNvZnRUZXN0Q0EwHhcNMTEwNzI4MTIxMzU3WhcNMTQwNzI4MTIxMzU3WjAr\r\n' +
        'MRQwEgYDVQQFEwsxMDAyNzUzMzI1QzETMBEGA1UEAxMKMTAwMjc1MzMyNTCCASIw\r\n' +
        'DQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALHCogo7LVUkxWsMIc/0jgH2PCLt\r\n' +
        'ukbATPehxWBG1XUPrz53lWgFJzlZaKLlLVVnXrfULaifuOKlZP6SM1JQlL1JuYgY\r\n' +
        'AdgZyHjderNIk5NsSTmefwonSn/ukri5IRTH420oHtSjxk6+/DXlWnQy5OzTN6Bq\r\n' +
        'jVJo8L+TTmf2jWuEam5cWa+YVP2k3tIqX5yMUDFjKO4znHdtIkHnBE0Kx03rWQRB\r\n' +
        'TSYWDgDm2gttdOs9JVeuW0nnwQj27uo9gOR0iyaUjVrKLZ95p6zpXhM4uMSVRNeo\r\n' +
        'LqkdqP2n+4pDXZVqLNgjkHQUS/xq9Q/kYgT2J7wkGfYxP9to7TG7vra1eOECAwEA\r\n' +
        'AaOB7zCB7DAOBgNVHQ8BAf8EBAMCBSAwDAYDVR0TAQH/BAIwADAdBgNVHQ4EFgQU\r\n' +
        'NDJ2BZIk6ukLqkdmttH12bu2leswOgYDVR0fBDMwMTAvoC2gK4YpaHR0cDovL2Ny\r\n' +
        'bC5lbHN0ZXIuZGUvRWxzdGVyU29mdFRlc3RDQS5jcmwwcQYDVR0jBGowaIAU1R9A\r\n' +
        'HmpdzaxK3v+ihQsEpAFgzOKhSqRIMEYxCzAJBgNVBAYTAkRFMQ8wDQYDVQQKEwZF\r\n' +
        'bHN0ZXIxDzANBgNVBAsTBlJvb3RDQTEVMBMGA1UEAxMMRWxzdGVyUm9vdENBggQ7\r\n' +
        'msqPMEEGCSqGSIb3DQEBCjA0oA8wDQYJYIZIAWUDBAIBBQChHDAaBgkqhkiG9w0B\r\n' +
        'AQgwDQYJYIZIAWUDBAIBBQCiAwIBIAOCAQEAJBYNRZpe+z3yPPLV539Yci6OfjVg\r\n' +
        'vs1e3rvSvcpFaqRJ8vZ8WNx3uuRQZ6B4Z3YEc00UJAOl3wU6KhamyryK2YvCrPg+\r\n' +
        'TS5QDXNaO2z/rAnY1wWSlwBPlhqpMRrNv9cRXBcgK5YxprjytCVYN0UHdintgYxG\r\n' +
        'fg7QYiFb00UXxAza1AFrpG+RqySFfO1scmu4kgpeb6A3USnQ0r6rZz6dt6NqgZZ6\r\n' +
        'oUpDOCvnS9XSOWuvJirV8hIU0KAagguTbwfTqt9nt0wDlwZpemsJZ4Vvnvy8d9Jf\r\n' +
        'zA68EWHbZLr2QP9hb3sHCWJgplMsTJnUwRfi2hf5KNtP8Xg5DSLMfTEbhw==\r\n' +
        '-----END CERTIFICATE-----\r\n';
      var issuerPem = '-----BEGIN CERTIFICATE-----\r\n' +
        'MIIEZDCCAxigAwIBAgIEO5rKjzBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQC\r\n' +
        'AQUAoRwwGgYJKoZIhvcNAQEIMA0GCWCGSAFlAwQCAQUAogMCASAwRjELMAkGA1UE\r\n' +
        'BhMCREUxDzANBgNVBAoTBkVsc3RlcjEPMA0GA1UECxMGUm9vdENBMRUwEwYDVQQD\r\n' +
        'EwxFbHN0ZXJSb290Q0EwHhcNMTEwNzI4MTExNzI4WhcNMTYwNzI4MTExNzI4WjBG\r\n' +
        'MQswCQYDVQQGEwJERTEPMA0GA1UEChMGRWxzdGVyMQswCQYDVQQLEwJDQTEZMBcG\r\n' +
        'A1UEAxMQRWxzdGVyU29mdFRlc3RDQTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCC\r\n' +
        'AQoCggEBAMFpz3sXnXq4ZUBdYdpG5DJVfITLXYwXPfEJzr1pLRfJ2eMPn7k3B/2g\r\n' +
        'bvuH30zKmDRjlfV51sFw4l1l+cQugzy5FEOrfE6g7IvhpBUf9SQujVWtE3BoSRR5\r\n' +
        'pSGbIWC7sm2SG0drpoCRpL0xmWZlAUS5mz7hBecJC/kKkKeOxUg5h492XQgWd0ow\r\n' +
        '6GlyQBxJCmxgQBMnLS0stecs234hR5gvTHic50Ey+gRMPsTyco2Fm0FqvXtBuOsj\r\n' +
        'zAW7Nk2hnM6awFHVMDBLm+ClE1ww0dLW0ujkdoGsTEbvmM/w8MBI6WAiWaanjK/x\r\n' +
        'lStmQeUVXKd+AfuzT/FIPrwANcC1qGUCAwEAAaOB8TCB7jAOBgNVHQ8BAf8EBAMC\r\n' +
        'AQYwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4EFgQU1R9AHmpdzaxK3v+ihQsE\r\n' +
        'pAFgzOIwNgYDVR0fBC8wLTAroCmgJ4YlaHR0cDovL2NybC5lbHN0ZXIuZGUvRWxz\r\n' +
        'dGVyUm9vdENBLmNybDBxBgNVHSMEajBogBS3zfTokckL2H/fTojW02K+metEcaFK\r\n' +
        'pEgwRjELMAkGA1UEBhMCREUxDzANBgNVBAoTBkVsc3RlcjEPMA0GA1UECxMGUm9v\r\n' +
        'dENBMRUwEwYDVQQDEwxFbHN0ZXJSb290Q0GCBDuaylowQQYJKoZIhvcNAQEKMDSg\r\n' +
        'DzANBglghkgBZQMEAgEFAKEcMBoGCSqGSIb3DQEBCDANBglghkgBZQMEAgEFAKID\r\n' +
        'AgEgA4IBAQBjT107fBmSfQNUYCpXIlaS/pogPoCahuC1g8QDtq6IEVXoEgXCzfVN\r\n' +
        'JYHyYOQOraP4O2LEcXpo/oc0MMpVF06QLKG/KieUE0mrZnsCJ3GLSJkM8tI8bRHj\r\n' +
        '8tAhlViMacUqnKKufCs/rIN25JB57+sCyFqjtRbSt88e+xqFJ5I79Btp/bNtoj2G\r\n' +
        'OJGl997EPua9/yJuvdA9W67WO/KwEh+FqylB1pAapccOHqttwu4QJIc/XJfG5rrf\r\n' +
        '8QZz8HIuOcroA4zIrprQ1nJRCuMII04ueDtBVz1eIEmqNEUkr09JdK8M0LKH0lMK\r\n' +
        'Ysgjai/P2mPVVwhVw6dHzUVRLXh3xIQr\r\n' +
        '-----END CERTIFICATE-----\r\n';
      var cert = PKI.certificateFromPem(certPem, true);
      var issuer = PKI.certificateFromPem(issuerPem);
      ASSERT.ok(issuer.verify(cert));
    });

    it('should verify RSASSA-PSS certificate with saltLength 128', function() {
      // a saltLength of 128 or more takes more than one DER content byte
      // openssl req -x509 -newkey rsa:2048 -sha256
      //   -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:128
      //   -sigopt rsa_mgf1_md:sha256
      var certPem =
        '-----BEGIN CERTIFICATE-----\r\n' +
        'MIIDhzCCAjqgAwIBAgIUb3mDHb/jIEL+B36k9Zc+99QSkA8wQgYJKoZIhvcNAQEK\r\n' +
        'MDWgDzANBglghkgBZQMEAgEFAKEcMBoGCSqGSIb3DQEBCDANBglghkgBZQMEAgEF\r\n' +
        'AKIEAgIAgDAdMRswGQYDVQQDDBJmb3JnZS1wc3Mtc2FsdC0xMjgwIBcNMjYxMjE5\r\n' +
        'MDIyNDI4WhgPMjEyNjExMjUwMjI0MjhaMB0xGzAZBgNVBAMMEmZvcmdlLXBzcy1z\r\n' +
        'YWx0LTEyODCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAO5FUS+uHjqZ\r\n' +
        '4jteerf+ACEH5EDrulo4v3RidB5fGR6ajtjxaZv4qoJDdCkDu6rhClxUyT+PTbtK\r\n' +
        'Ohl55/rJzX1uuyJy+qBzMFv8NlHjDIFeZDJ9KNwn9aQnyQ/HRf+KVg5a/sb/WmZi\r\n' +
        'sYQZl5Rb5Fp+S4FqjPIKLI+Un4pxCVYga1eCPF/U0f7qt4Vhgi2Ptmrnutbw8hvD\r\n' +
        '7Hi0x2m67tHve0yjSkCOxpq0Vb/Cko0WwECPw6JRg+YVaCTsfAcf+Z06eeHu5jAa\r\n' +
        '+FzUFgFrdVGM3fKkQ/K2nbkuG5XlEJHs77qs2OQ3Rq5+Y8efYMzUyDUGGshh4G0h\r\n' +
        'wX8zW4xvaHkCAwEAAaNTMFEwHQYDVR0OBBYEFDqDgAP7F2m3HQ0XbVJiRGoxv+PX\r\n' +
        'MB8GA1UdIwQYMBaAFDqDgAP7F2m3HQ0XbVJiRGoxv+PXMA8GA1UdEwEB/wQFMAMB\r\n' +
        'Af8wQgYJKoZIhvcNAQEKMDWgDzANBglghkgBZQMEAgEFAKEcMBoGCSqGSIb3DQEB\r\n' +
        'CDANBglghkgBZQMEAgEFAKIEAgIAgAOCAQEAWrA2W1lnhB7GRoOQSpiEEX6PfSw5\r\n' +
        '4FoVWiMjqX98L/dq7xL95wSaxyqKy+40C1uSOcY2zMIW75wOJfxx+Jwe8R8CkSK8\r\n' +
        'API543fqr8XN525vLNLQYPI4ecmJV0AvoY73g9fJryi5LeTcpfB6aLayWsBZsq6a\r\n' +
        'PAZq9DrVbUrG9FtmqDz9yie4+NAifxLzDsgEWk3+P/tJDQq0cgrtrFe9ElQgAvdp\r\n' +
        'Qb7gcVe4e0FUWu+JI7ioBrh0fHWRC+PJDtkcYi46Xu3waIwuRE8T1OWu3XHOTLOP\r\n' +
        'o/7li9smrr7M7Dhb+fd89t6fBCD0YYEQHlygS74PbNpzzG4GpBGgP+FzJw==\r\n' +
        '-----END CERTIFICATE-----\r\n';
      var cert = PKI.certificateFromPem(certPem);
      ASSERT.equal(cert.signatureParameters.saltLength, 128);
      ASSERT.ok(cert.verify(cert));
    });

    describe('signature scheme of the child certificate', function() {
      // see GHSA-9wg5-mj3p-v49q
      // the padding scheme (PKCS#1 v1.5 or RSASSA-PSS) must come from the
      // child's signature algorithm, not the issuer's
      var rootV15Pem = '-----BEGIN CERTIFICATE-----\r\n' +
        'MIIBuTCCASKgAwIBAgIBATANBgkqhkiG9w0BAQsFADATMREwDwYDVQQDEwh2MTUg\r\n' +
        'cm9vdDAeFw0yNjAxMDEwMDAwMDBaFw00NjAxMDEwMDAwMDBaMBMxETAPBgNVBAMT\r\n' +
        'CHYxNSByb290MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDbsCOZsVF4jIW6\r\n' +
        'v6o7kQ4Xb0g9Po/lgSw2N/1PZJzMpIofiBPhVFMrmn52gAYORV9toAMX16Ttcm90\r\n' +
        'hm9QHyfBn11mPYCvwdjKTwGG54JVPYu5ySLSaRAFbfbdQ6lC2QFN4IKHOHPi8ieh\r\n' +
        'zB26mRciHhDq4cyrha7xJyNNez/3IQIDAQABox0wGzAMBgNVHRMEBTADAQH/MAsG\r\n' +
        'A1UdDwQEAwICBDANBgkqhkiG9w0BAQsFAAOBgQAw43yJkLqAWHvlLsUbEpUFkHt6\r\n' +
        'XecbM+G4tVcTNhzFExWQTZfLvmqlCih3cKb+2p7fik3ObAqmhNokEPRvH5oClrrB\r\n' +
        'zymyMWp6pnRHQzEkwJJ7gSNKcyXwiw3vGFBilisltXNd+OHvYx/Q9ULZPB2ys98j\r\n' +
        'nLjLlLf7OzWCqDZxEA==\r\n' +
        '-----END CERTIFICATE-----\r\n';
      var rootPssPem = '-----BEGIN CERTIFICATE-----\r\n' +
        'MIICITCCAVagAwIBAgIBATBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAQUA\r\n' +
        'oRwwGgYJKoZIhvcNAQEIMA0GCWCGSAFlAwQCAQUAogMCASAwEzERMA8GA1UEAxMI\r\n' +
        'cHNzIHJvb3QwHhcNMjYwMTAxMDAwMDAwWhcNNDYwMTAxMDAwMDAwWjATMREwDwYD\r\n' +
        'VQQDEwhwc3Mgcm9vdDCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEAv3pF8oFf\r\n' +
        'ODmfD4fGNYv7J+gP6LPFkWzB3QXZqzSgLYuqzWMbf4J6mg/fKj5cFLNzae8BIW6s\r\n' +
        '15MOve3z9ZmNAwO8y9et4P6qA3OdMsaHnISOa/bbHxiBOMQDZCSfcppbcOB+NC5e\r\n' +
        'aEq81nzSx3XYvdizElezopi10T1nosbVb58CAwEAAaMdMBswDAYDVR0TBAUwAwEB\r\n' +
        '/zALBgNVHQ8EBAMCAgQwQQYJKoZIhvcNAQEKMDSgDzANBglghkgBZQMEAgEFAKEc\r\n' +
        'MBoGCSqGSIb3DQEBCDANBglghkgBZQMEAgEFAKIDAgEgA4GBAAl78GBMWfQH0FZv\r\n' +
        'zRdMn3cOXBiQmcAgF5c4z7r99UYMp2fum85HULiB9PbeBCQd73maGgk8HuxMp629\r\n' +
        'tFTG0asrkzsgNRT7DemR2zIIftdOUdZX1dvSFKkY4ivWIWm8Qr7jcsJ2RHXhtCor\r\n' +
        'wZHZbx2SPIMp6gTgxyH9PvD/+nlp\r\n' +
        '-----END CERTIFICATE-----\r\n';
      var leafPssLabelV15SigPem = '-----BEGIN CERTIFICATE-----\r\n' +
        'MIICGjCCAU+gAwIBAgIBAjBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAQUA\r\n' +
        'oRwwGgYJKoZIhvcNAQEIMA0GCWCGSAFlAwQCAQUAogMCASAwEzERMA8GA1UEAxMI\r\n' +
        'djE1IHJvb3QwHhcNMjYwMTAxMDAwMDAwWhcNNDYwMTAxMDAwMDAwWjAPMQ0wCwYD\r\n' +
        'VQQDEwRsZWFmMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDLLWHmyt5iKOBy\r\n' +
        '5aSdpudazIjxLUSaTQ1IHGlFqlqvXvjXbh22mY/F/HYXpk55Xt2EkeaiSMBFZep+\r\n' +
        'NXLLPr3sQQcoxjQfuj1BB4I1aQEk0A9Aus2+BB2N6lYLHxDp9tt0pCK1x2riI6sg\r\n' +
        '18/eVHDvpp6yT48ilRaa/9KPy8nGCQIDAQABoxowGDAJBgNVHRMEAjAAMAsGA1Ud\r\n' +
        'DwQEAwIHgDBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAQUAoRwwGgYJKoZI\r\n' +
        'hvcNAQEIMA0GCWCGSAFlAwQCAQUAogMCASADgYEAFK4WUzJR8QBUdKlVZKV+iNp3\r\n' +
        'FmT/MFcX32hNTTK6TQmqhVCc8ueHZGBgWUIoQZ54QKDTVVzq+ZYTM+uOklf+0O+N\r\n' +
        'mZJ9zculWW76SLDaQipuP0LTh0h8qLWMGNJpVSP9vGJjPw3/a3E73Avvvu8kTsdV\r\n' +
        'aki9ShXtkJ/wIuR7iwU=\r\n' +
        '-----END CERTIFICATE-----\r\n';
      // leafV15Pem relabeled as RSASSA-PSS in the outer (unsigned)
      // signatureAlgorithm only, which needs no private key
      var leafV15RelabeledPssPem = '-----BEGIN CERTIFICATE-----\r\n' +
        'MIIB5jCCARugAwIBAgIBAjANBgkqhkiG9w0BAQsFADATMREwDwYDVQQDEwh2MTUg\r\n' +
        'cm9vdDAeFw0yNjAxMDEwMDAwMDBaFw00NjAxMDEwMDAwMDBaMA8xDTALBgNVBAMT\r\n' +
        'BGxlYWYwgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBAMstYebK3mIo4HLlpJ2m\r\n' +
        '51rMiPEtRJpNDUgcaUWqWq9e+NduHbaZj8X8dhemTnle3YSR5qJIwEVl6n41css+\r\n' +
        'vexBByjGNB+6PUEHgjVpASTQD0C6zb4EHY3qVgsfEOn223SkIrXHauIjqyDXz95U\r\n' +
        'cO+mnrJPjyKVFpr/0o/LycYJAgMBAAGjGjAYMAkGA1UdEwQCMAAwCwYDVR0PBAQD\r\n' +
        'AgeAMEEGCSqGSIb3DQEBCjA0oA8wDQYJYIZIAWUDBAIBBQChHDAaBgkqhkiG9w0B\r\n' +
        'AQgwDQYJYIZIAWUDBAIBBQCiAwIBIAOBgQCalxZWTNjQ3mwrsKhe9ewd+CtVjA0u\r\n' +
        'qYUgKbB3UJxchBGqT0VHOme+j4Sxlzrlt36LzWrDylg5tOZASBPnqQU8/FpQ7gKy\r\n' +
        'KM9ksJLU6xs7HBG5dhUbKRC1B5Rub2t8KjxZerrqDUPyVJ8fxCc5N5N/ZAe8bqE8\r\n' +
        'bXSQcIQhub3RdQ==\r\n' +
        '-----END CERTIFICATE-----\r\n';
      var leafV15UnderPssPem = '-----BEGIN CERTIFICATE-----\r\n' +
        'MIIBsjCCARugAwIBAgIBAjANBgkqhkiG9w0BAQsFADATMREwDwYDVQQDEwhwc3Mg\r\n' +
        'cm9vdDAeFw0yNjAxMDEwMDAwMDBaFw00NjAxMDEwMDAwMDBaMA8xDTALBgNVBAMT\r\n' +
        'BGxlYWYwgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBAMstYebK3mIo4HLlpJ2m\r\n' +
        '51rMiPEtRJpNDUgcaUWqWq9e+NduHbaZj8X8dhemTnle3YSR5qJIwEVl6n41css+\r\n' +
        'vexBByjGNB+6PUEHgjVpASTQD0C6zb4EHY3qVgsfEOn223SkIrXHauIjqyDXz95U\r\n' +
        'cO+mnrJPjyKVFpr/0o/LycYJAgMBAAGjGjAYMAkGA1UdEwQCMAAwCwYDVR0PBAQD\r\n' +
        'AgeAMA0GCSqGSIb3DQEBCwUAA4GBAFoV6YBep2lOkK9J9T++muoLDQ+I0jmYPyxt\r\n' +
        'QaWPntVKZrz84JksdWcQpj3Wp5kU/5uD0HODLS3ajs/836M7X5T8DL01+6G4kK7b\r\n' +
        'NZc2spN5ETnWEp1M8ZejF3yD/Tkkyr8vtcwthYkbzXVMbkAWO7XbIATogFwmHc3H\r\n' +
        'GOzzFdal\r\n' +
        '-----END CERTIFICATE-----\r\n';
      var leafPssUnderV15Pem = '-----BEGIN CERTIFICATE-----\r\n' +
        'MIICGjCCAU+gAwIBAgIBAjBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAQUA\r\n' +
        'oRwwGgYJKoZIhvcNAQEIMA0GCWCGSAFlAwQCAQUAogMCASAwEzERMA8GA1UEAxMI\r\n' +
        'djE1IHJvb3QwHhcNMjYwMTAxMDAwMDAwWhcNNDYwMTAxMDAwMDAwWjAPMQ0wCwYD\r\n' +
        'VQQDEwRsZWFmMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDLLWHmyt5iKOBy\r\n' +
        '5aSdpudazIjxLUSaTQ1IHGlFqlqvXvjXbh22mY/F/HYXpk55Xt2EkeaiSMBFZep+\r\n' +
        'NXLLPr3sQQcoxjQfuj1BB4I1aQEk0A9Aus2+BB2N6lYLHxDp9tt0pCK1x2riI6sg\r\n' +
        '18/eVHDvpp6yT48ilRaa/9KPy8nGCQIDAQABoxowGDAJBgNVHRMEAjAAMAsGA1Ud\r\n' +
        'DwQEAwIHgDBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAQUAoRwwGgYJKoZI\r\n' +
        'hvcNAQEIMA0GCWCGSAFlAwQCAQUAogMCASADgYEAPXmnpF+A+uQp8Wrp5YQ9GCtp\r\n' +
        'evOZ/H2d2abwIsiuJnbyQOtB5yg5b722VotU0usvP/az0Ltmm4iW24LIsy/K+wOd\r\n' +
        'w8xqNX1HnOEGqcnnk0nmpqek7aVZalJMM3IWdVXI6hhJzdJqLqCJTjv728wA3fs8\r\n' +
        '4h8OMcGE0i/wJ6zuy8E=\r\n' +
        '-----END CERTIFICATE-----\r\n';

      function _verify(rootPem, leafPem) {
        var caStore = PKI.createCaStore([PKI.certificateFromPem(rootPem)]);
        return PKI.verifyCertificateChain(
          caStore, [PKI.certificateFromPem(leafPem)]);
      }

      function _checkInvalid(rootPem, leafPem) {
        ASSERT.throws(function() {
          _verify(rootPem, leafPem);
        }, function(err) {
          return err.message === 'Certificate signature is invalid.' &&
            err.error === PKI.certificateError.bad_certificate;
        });
      }

      it('should reject an RSASSA-PSS certificate signed with PKCS#1 v1.5',
        function() {
          _checkInvalid(rootV15Pem, leafPssLabelV15SigPem);
        });

      it('should reject a PKCS#1 v1.5 certificate relabeled as RSASSA-PSS',
        function() {
          _checkInvalid(rootV15Pem, leafV15RelabeledPssPem);
        });

      it('should verify a PKCS#1 v1.5 certificate from an RSASSA-PSS issuer',
        function() {
          ASSERT.equal(_verify(rootPssPem, leafV15UnderPssPem), true);
        });

      it('should verify an RSASSA-PSS certificate from a PKCS#1 v1.5 issuer',
        function() {
          ASSERT.equal(_verify(rootV15Pem, leafPssUnderV15Pem), true);
        });
    });

    it('should parse certificate with ASN.1 signature data', function() {
      // signature has bytes that could look like ASN.1 data
      // TODO: add more similar tests with possible ASN.1 data in BIT
      // .. STRINGS that are just data.
      var certPem =
        '-----BEGIN CERTIFICATE-----\r\n' +
        'MIIDsjCCApqgAwIBAgIUR+JnrOX42d+AXaXwLDWYsxmr+DwwDQYJKoZIhvcNAQEL\r\n' +
        'BQAwgYgxJjAkBgNVBAMMHVRlc3QgSW50ZXJtZWRpYXRlIENlcnRpZmljYXRlMSEw\r\n' +
        'HwYDVQQLDBhUZXN0IE9yZ2FuaXphdGlvbmFsIFVuaXQxGjAYBgNVBAoMEVRlc3Qg\r\n' +
        'T3JnYW5pemF0aW9uMRIwEAYDVQQHDAlUZXN0IENpdHkxCzAJBgNVBAYTAlVTMB4X\r\n' +
        'DTE3MDEzMDE1NTk0MloXDTIyMDEzMDE1NTk0MlowezEZMBcGA1UEAwwQVGVzdCBD\r\n' +
        'ZXJ0aWZpY2F0ZTEhMB8GA1UECwwYVGVzdCBPcmdhbml6YXRpb25hbCBVbml0MRow\r\n' +
        'GAYDVQQKDBFUZXN0IE9yZ2FuaXphdGlvbjESMBAGA1UEBwwJVGVzdCBDaXR5MQsw\r\n' +
        'CQYDVQQGEwJVUzCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAMEBoBE9\r\n' +
        'Kprzj7LRbK0JHKSNI93eKFDgkRc1lQWVf2cVyU6bncBDdxrCFLG6vadpQzPQDCJs\r\n' +
        'ePlzM4J2TueTtbNTgLj3EBwwB1Ju9kOidxn5hCASWR0EObLiHSq3zlM/ABZOEOtz\r\n' +
        'hPTGWnp7jfoDeTgK/zNnCsqdT1w1nzsz1u8zZ+96dEul6RC313CxV5Xq+Qacky8f\r\n' +
        '2tug0wgvmcYqfd6AIg0btIjhREsulJK0QqSjqmzkLiDBJRsOHzi9zAusYBkvqUMj\r\n' +
        '9ae2j4adIHKNzzgRAif8Bu9yXZ0iK3im6BQhBiC+unwMRAjbHdPI73ASJFdqjHb0\r\n' +
        'uAkno0WIORHnQvECAwEAAaMgMB4wDgYDVR0PAQH/BAQDAgbAMAwGA1UdEwEB/wQC\r\n' +
        'MAAwDQYJKoZIhvcNAQELBQADggEBACsFnYH7ByzOFQo5zdOJp4NcmV6yDaTgJoEg\r\n' +
        '71oPI0bgRkpde2rJT7E41fxxajIGbGgVnvIT2yo2QZNRTJjrnzIoVAfOsgWSp8jf\r\n' +
        'L6HjyZwK5L6ziBfPYnCAzRC4mwjgR2EkEhbA/HDZCko5CfRR8WIKVmtGweIL/5I+\r\n' +
        '9aUG7lUKbf3aGLnBMG6YzThNnMW1a4EZt7EZUlz4mZ3C7KH1lqdmeaZT+BdnZFL2\r\n' +
        'Mjf0zXRaL1k1BpBrzPfmfWfE+gx7EAWF6E/iDu+g1PhX678vFEJiAQkINVwkjA1d\r\n' +
        '/fpSWNjJEEVPrhWwmoK5+xfM5qC9una9BfFwaUOdYDH59BN6jHE=\r\n' +
        '-----END CERTIFICATE-----\r\n';
      // round trip pem -> cert -> asn1 -> der -> asn1 -> cert -> pem
      var inCert = PKI.certificateFromPem(certPem);
      var inAsn1 = PKI.certificateToAsn1(inCert);
      var inDer = ASN1.toDer(inAsn1);
      var outAsn1 = ASN1.fromDer(inDer);
      var outCert = PKI.certificateFromAsn1(outAsn1);
      var outPem = PKI.certificateToPem(outCert);
      ASSERT.equal(certPem, outPem);
    });

    it('should require basicConstraints on non-leaf certificates', function() {
      // see GHSA-2328-f5f3-gj25 and PoC in /tests/pocs/
      // the same fixed keys for all certificates, generating keys is slow
      var keys = {
        privateKey: PKI.privateKeyFromPem(_pem.privateKey),
        publicKey: PKI.publicKeyFromPem(_pem.publicKey)
      };

      // 1. Create a legitimate Root CA (self-signed, with basicConstraints
      // cA=true)
      var rootKeys = keys;
      var rootCert = PKI.createCertificate();
      rootCert.publicKey = rootKeys.publicKey;
      rootCert.serialNumber = '01';
      rootCert.validity.notBefore = new Date();
      rootCert.validity.notAfter = new Date();
      rootCert.validity.notAfter.setFullYear(rootCert.validity.notBefore.getFullYear() + 10);

      var rootAttrs = [
        {name: 'commonName', value: 'Legitimate Root CA'},
        {name: 'organizationName', value: 'PoC Security Test'}
      ];
      rootCert.setSubject(rootAttrs);
      rootCert.setIssuer(rootAttrs);
      rootCert.setExtensions([
        {name: 'basicConstraints', cA: true, critical: true},
        {name: 'keyUsage', keyCertSign: true, cRLSign: true, critical: true}
      ]);
      rootCert.sign(rootKeys.privateKey, MD.sha256.create());

      // 2. Create a "leaf" certificate signed by root — NO basicConstraints,
      // NO keyUsage This certificate should NOT be allowed to sign other
      // certificates
      var leafKeys = keys;
      var leafCert = PKI.createCertificate();
      leafCert.publicKey = leafKeys.publicKey;
      leafCert.serialNumber = '02';
      leafCert.validity.notBefore = new Date();
      leafCert.validity.notAfter = new Date();
      leafCert.validity.notAfter.setFullYear(leafCert.validity.notBefore.getFullYear() + 5);

      var leafAttrs = [
        {name: 'commonName', value: 'Non-CA Leaf Certificate'},
        {name: 'organizationName', value: 'PoC Security Test'}
      ];
      leafCert.setSubject(leafAttrs);
      leafCert.setIssuer(rootAttrs);
      // NO basicConstraints extension — NO keyUsage extension
      leafCert.sign(rootKeys.privateKey, MD.sha256.create());

      // 3. Create a "victim" certificate signed by the leaf
      // This simulates an attacker using a non-CA cert to forge certificates
      var victimKeys = keys;
      var victimCert = PKI.createCertificate();
      victimCert.publicKey = victimKeys.publicKey;
      victimCert.serialNumber = '03';
      victimCert.validity.notBefore = new Date();
      victimCert.validity.notAfter = new Date();
      victimCert.validity.notAfter.setFullYear(victimCert.validity.notBefore.getFullYear() + 1);

      var victimAttrs = [
        {name: 'commonName', value: 'victim.example.com'},
        {name: 'organizationName', value: 'Victim Corp'}
      ];
      victimCert.setSubject(victimAttrs);
      victimCert.setIssuer(leafAttrs);
      victimCert.sign(leafKeys.privateKey, MD.sha256.create());

      // 4. Verify the chain: root -> leaf -> victim
      var caStore = PKI.createCaStore([rootCert]);

      ASSERT.throws(
        function() {
          PKI.verifyCertificateChain(caStore, [victimCert, leafCert]);
        },
        function(err) {
          var exMsg =
            'Certificate is missing basicConstraints extension and cannot ' +
            'be used as a CA.';
          var exErr = 'forge.pki.BadCertificate';
          return err.message === exMsg && err.error === exErr;
        }
      );
    });

    it('should reject certificates with extensions that are not version 3',
      function() {
        var keys = {
          privateKey: PKI.privateKeyFromPem(_pem.privateKey),
          publicKey: PKI.publicKeyFromPem(_pem.publicKey)
        };
        var rootAttrs = [
          {name: 'commonName', value: 'Test Root CA'}
        ];
        var rootCert = PKI.createCertificate();
        rootCert.publicKey = keys.publicKey;
        rootCert.serialNumber = '01';
        rootCert.validity.notBefore = new Date();
        rootCert.validity.notAfter = new Date();
        rootCert.validity.notAfter.setFullYear(
          rootCert.validity.notBefore.getFullYear() + 1);
        rootCert.setSubject(rootAttrs);
        rootCert.setIssuer(rootAttrs);
        rootCert.setExtensions([
          {name: 'basicConstraints', cA: true, critical: true},
          {name: 'keyUsage', keyCertSign: true, cRLSign: true,
            critical: true}
        ]);
        rootCert.sign(keys.privateKey, MD.sha256.create());

        var leafAttrs = [
          {name: 'commonName', value: 'leaf.example.com'}
        ];
        var leafCert = PKI.createCertificate();
        leafCert.publicKey = keys.publicKey;
        leafCert.serialNumber = '02';
        leafCert.validity.notBefore = new Date();
        leafCert.validity.notAfter = new Date();
        leafCert.validity.notAfter.setFullYear(
          leafCert.validity.notBefore.getFullYear() + 1);
        leafCert.setSubject(leafAttrs);
        leafCert.setIssuer(rootAttrs);
        leafCert.setExtensions([
          {name: 'subjectAltName', altNames: [
            {type: 2, value: 'leaf.example.com'}
          ]}
        ]);
        leafCert.version = 0;
        leafCert.sign(keys.privateKey, MD.sha256.create());

        var caStore = PKI.createCaStore([rootCert]);
        ASSERT.throws(
          function() {
            PKI.verifyCertificateChain(caStore, [leafCert]);
          },
          function(err) {
            return err.message ===
              'Certificate has extensions but version is not 3.' &&
              err.error === PKI.certificateError.bad_certificate;
          }
        );
      });

    it('should ignore deprecated basicConstraints OIDs in chain verification', function() {
      // see GHSA-5x38-2vff-x55p and PoC in /tests/pocs/
      function checkError(regex) {
        return function(err) {
          return regex.test(err.message) &&
            err.error === 'forge.pki.BadCertificate';
        };
      }

      // root <- non-CA with forged 2.5.29.10 {cA TRUE} before the genuine
      // 2.5.29.19 {cA FALSE} <- leaf
      ASSERT.throws(function() {
        verifyBasicConstraintsChain([[
          {id: '2.5.29.10', cA: true},
          {id: '2.5.29.19', cA: false}
        ]]);
      }, checkError(/basicConstraints indicates the certificate is not a CA/));

      // same with the deprecated OID 2.5.29.13
      ASSERT.throws(function() {
        verifyBasicConstraintsChain([[
          {id: '2.5.29.13', cA: true},
          {id: '2.5.29.19', cA: false}
        ]]);
      }, checkError(/basicConstraints indicates the certificate is not a CA/));

      // root <- non-CA with only a forged 2.5.29.10 {cA TRUE} <- leaf
      ASSERT.throws(function() {
        verifyBasicConstraintsChain([[{id: '2.5.29.10', cA: true}]]);
      }, checkError(/missing basicConstraints extension/));

      // root <- CA with forged 2.5.29.10 {cA TRUE} before the genuine
      // 2.5.29.19 {cA TRUE, pathLenConstraint 0} <- CA <- leaf
      ASSERT.throws(function() {
        verifyBasicConstraintsChain([[
          {id: '2.5.29.10', cA: true},
          {id: '2.5.29.19', cA: true, pathLenConstraint: 0},
          {name: 'keyUsage', keyCertSign: true}
        ], [
          {id: '2.5.29.19', cA: true},
          {name: 'keyUsage', keyCertSign: true}
        ]]);
      }, checkError(/pathLenConstraint violated/));
    });

    it('should verify chains using basicConstraints 2.5.29.19', function() {
      // root <- CA <- leaf
      ASSERT.equal(verifyBasicConstraintsChain([[
        {name: 'basicConstraints', cA: true},
        {name: 'keyUsage', keyCertSign: true}
      ]]), true);

      // root <- CA (pathLenConstraint 0) <- leaf
      ASSERT.equal(verifyBasicConstraintsChain([[
        {id: '2.5.29.19', cA: true, pathLenConstraint: 0},
        {name: 'keyUsage', keyCertSign: true}
      ]]), true);

      // root <- CA with a deprecated 2.5.29.10 {cA FALSE} before the genuine
      // 2.5.29.19 {cA TRUE} <- leaf
      ASSERT.equal(verifyBasicConstraintsChain([[
        {id: '2.5.29.10', cA: false},
        {id: '2.5.29.19', cA: true},
        {name: 'keyUsage', keyCertSign: true}
      ]]), true);
    });

    it('should enforce pathLenConstraint on CA certificates without keyUsage', function() {
      // see GHSA-h46v-rmh6-fq4f and PoC in /tests/pocs/
      function isPathLenError(err) {
        return /pathLenConstraint violated/.test(err.message) &&
          err.error === 'forge.pki.BadCertificate';
      }

      // root <- CA (pathLenConstraint 0, no keyUsage) <- CA <- leaf
      ASSERT.throws(function() {
        verifyPathLenChain([{pathLenConstraint: 0}, {}]);
      }, isPathLenError);

      // root <- CA (pathLenConstraint 1, no keyUsage) <- CA <- CA <- leaf
      ASSERT.throws(function() {
        verifyPathLenChain([{pathLenConstraint: 1}, {}, {}]);
      }, isPathLenError);

      // same as the first chain but with keyUsage
      ASSERT.throws(function() {
        verifyPathLenChain([{pathLenConstraint: 0, keyUsage: true}, {}]);
      }, isPathLenError);
    });

    it('should verify chains within pathLenConstraint on CA certificates without keyUsage', function() {
      // root <- CA (pathLenConstraint 0, no keyUsage) <- leaf
      ASSERT.equal(verifyPathLenChain([{pathLenConstraint: 0}]), true);

      // root <- CA (pathLenConstraint 1, no keyUsage) <- CA <- leaf
      ASSERT.equal(verifyPathLenChain([{pathLenConstraint: 1}, {}]), true);

      // every CA at its pathLenConstraint limit
      ASSERT.equal(verifyPathLenChain([
        {pathLenConstraint: 2},
        {pathLenConstraint: 1},
        {pathLenConstraint: 0}
      ]), true);

      // no pathLenConstraint and no keyUsage on any CA
      ASSERT.equal(verifyPathLenChain([{}, {}, {}]), true);
    });

    it('should reject certificates with duplicate extensions', function() {
      // see GHSA-4f2g-8g52-xpr2 and PoC in /tests/pocs/
      function checkError(regex, error) {
        return function(err) {
          return regex.test(err.message) && err.error === error;
        };
      }
      var isDuplicate = checkError(/duplicate extension/,
        'forge.pki.BadCertificate');

      // root <- CA with a requested {cA TRUE} copied before the issuer's
      // {cA TRUE, pathLenConstraint 0} <- CA <- leaf
      ASSERT.throws(function() {
        verifyBasicConstraintsChain([[
          {id: '2.5.29.19', cA: true},
          {id: '2.5.29.19', cA: true, pathLenConstraint: 0},
          {name: 'keyUsage', keyCertSign: true}
        ], [
          {id: '2.5.29.19', cA: true},
          {name: 'keyUsage', keyCertSign: true}
        ]]);
      }, isDuplicate);

      // root <- non-CA with requested {cA TRUE} and keyCertSign copied
      // before the issuer's {cA FALSE} and digitalSignature <- leaf
      ASSERT.throws(function() {
        verifyBasicConstraintsChain([[
          {id: '2.5.29.19', cA: true},
          {name: 'keyUsage', keyCertSign: true},
          {id: '2.5.29.19', cA: false},
          {name: 'keyUsage', digitalSignature: true}
        ]]);
      }, isDuplicate);

      // root <- CA <- leaf with two subjectAltName extensions
      ASSERT.throws(function() {
        verifyBasicConstraintsChain([[
          {name: 'basicConstraints', cA: true},
          {name: 'keyUsage', keyCertSign: true}
        ]], [
          {name: 'subjectAltName', altNames: [{type: 2, value: 'a.com'}]},
          {name: 'subjectAltName', altNames: [{type: 2, value: 'b.com'}]}
        ]);
      }, isDuplicate);

      // a critical deprecated basicConstraints OID is not supported
      ASSERT.throws(function() {
        verifyBasicConstraintsChain([[
          {id: '2.5.29.10', cA: true, critical: true},
          {id: '2.5.29.19', cA: true},
          {name: 'keyUsage', keyCertSign: true}
        ]]);
      }, checkError(/unsupported critical extension/,
        'forge.pki.UnsupportedCertificate'));

      // one of each, including a non-critical deprecated OID, is fine
      ASSERT.equal(verifyBasicConstraintsChain([[
        {id: '2.5.29.10', cA: false},
        {id: '2.5.29.19', cA: true, critical: true},
        {name: 'keyUsage', keyCertSign: true}
      ]], [
        {name: 'subjectAltName', altNames: [{type: 2, value: 'a.com'}]}
      ]), true);
    });

    describe('GHSA-gf9w-p28v-g2cc type checks', function() {
      // see GHSA-gf9w-p28v-g2cc and PoC in /tests/pocs/
      function _create(type, constructed, value) {
        return ASN1.create(
          ASN1.Class.UNIVERSAL, type, constructed, value);
      }

      // parses an extension with the given values after its OID
      function _parseExtension(values) {
        var ext = _create(ASN1.Type.SEQUENCE, true, [
          _create(ASN1.Type.OID, false, ASN1.oidToDer('1.2.3.4').getBytes())
        ].concat(values));
        return PKI.certificateExtensionFromAsn1(
          ASN1.fromDer(ASN1.toDer(ext).getBytes()));
      }

      it('should only accept an OCTET STRING extension value', function() {
        var critical = _create(ASN1.Type.BOOLEAN, false, '\xff');
        var value = _create(ASN1.Type.OCTETSTRING, false, '\x05\x00');

        var ext = _parseExtension([value]);
        ASSERT.equal(ext.critical, false);
        ASSERT.equal(ext.value, '\x05\x00');
        ext = _parseExtension([critical, value]);
        ASSERT.equal(ext.critical, true);
        ASSERT.equal(ext.value, '\x05\x00');

        var invalid = [
          [],
          [_create(ASN1.Type.BMPSTRING, false, '\x05\x00')],
          [_create(ASN1.Type.BMPSTRING, false, '\u0105\x00')],
          [_create(ASN1.Type.UTF8, false, '\x05\x00')],
          [ASN1.create(
            ASN1.Class.CONTEXT_SPECIFIC, ASN1.Type.OCTETSTRING, false,
            '\x05\x00')],
          [_create(ASN1.Type.OCTETSTRING, true, [value])]
        ];
        invalid.forEach(function(values) {
          ASSERT.throws(function() {
            _parseExtension([critical].concat(values));
          }, /Extension value is not an OCTET STRING/);
          if(values.length > 0) {
            ASSERT.throws(function() {
              _parseExtension(values);
            }, /Extension value is not an OCTET STRING/);
          }
        });
      });

      it('should check the types of RSASSA-PSS parameters', function() {
        // parses a certificate after changing its RSASSA-PSS parameters
        function _parse(change) {
          var cert = PKI.createCertificate();
          cert.publicKey = PKI.publicKeyFromPem(_pem.publicKey);
          cert.setSubject([{name: 'commonName', value: 'a'}]);
          cert.setIssuer([{name: 'commonName', value: 'a'}]);
          cert.signatureOid = cert.siginfo.algorithmOid =
            PKI.oids['RSASSA-PSS'];
          cert.signatureParameters = cert.siginfo.parameters = {
            hash: {algorithmOid: PKI.oids.sha256},
            mgf: {
              algorithmOid: PKI.oids.mgf1,
              hash: {algorithmOid: PKI.oids.sha256}
            },
            saltLength: 32
          };
          cert.signature = 'signature';
          var obj = PKI.certificateToAsn1(cert);
          change(obj.value[1].value[1].value);
          return PKI.certificateFromAsn1(
            ASN1.fromDer(ASN1.toDer(obj).getBytes()));
        }

        var cert = _parse(function() {});
        ASSERT.equal(
          cert.signatureParameters.hash.algorithmOid, PKI.oids.sha256);
        ASSERT.equal(cert.signatureParameters.saltLength, 32);

        // parameters with other types are not read, so the defaults are used
        cert = _parse(function(params) {
          params[0].value[0].type = ASN1.Type.SET;
          params[1].value[0].type = ASN1.Type.SET;
          params[2].value[0].type = ASN1.Type.BMPSTRING;
        });
        ASSERT.equal(
          cert.signatureParameters.hash.algorithmOid, PKI.oids.sha1);
        ASSERT.equal(
          cert.signatureParameters.mgf.hash.algorithmOid, PKI.oids.sha1);
        ASSERT.equal(cert.signatureParameters.saltLength, 20);
      });
    });
  });

  describe('malformed extensions', function() {
    var UNIVERSAL = ASN1.Class.UNIVERSAL;
    var CONTEXT = ASN1.Class.CONTEXT_SPECIFIC;

    function sequence(value) {
      return ASN1.create(UNIVERSAL, ASN1.Type.SEQUENCE, true, value);
    }

    // creates a primitive object
    function create(type, value, tagClass) {
      return ASN1.create(tagClass || UNIVERSAL, type, false, value);
    }

    // parses an extension with an ASN.1 object as its value
    function parse(name, value, critical) {
      var values = [
        create(ASN1.Type.OID, ASN1.oidToDer(PKI.oids[name]).getBytes()),
        create(ASN1.Type.OCTETSTRING, ASN1.toDer(value).getBytes())
      ];
      if(critical) {
        values.splice(1, 0, critical);
      }
      return PKI.certificateExtensionFromAsn1(
        ASN1.fromDer(ASN1.toDer(sequence(values)).getBytes()));
    }

    var TRUE = create(ASN1.Type.BOOLEAN, '\xff');
    var FALSE = create(ASN1.Type.BOOLEAN, '\x00');
    var ONE = create(ASN1.Type.INTEGER, '\x01');

    function checkBasicConstraints(value, cA, pathLenConstraint) {
      var ext = parse('basicConstraints', value);
      ASSERT.strictEqual(ext.cA, cA);
      ASSERT.strictEqual(ext.pathLenConstraint, pathLenConstraint);
    }

    it('should read basicConstraints', function() {
      checkBasicConstraints(sequence([]), false);
      checkBasicConstraints(sequence([TRUE]), true);
      checkBasicConstraints(sequence([TRUE, ONE]), true, 1);
      // not DER, but accepted
      checkBasicConstraints(sequence([FALSE]), false);
      checkBasicConstraints(sequence([create(ASN1.Type.BOOLEAN, '\x01')]), true);
      checkBasicConstraints(sequence([ONE]), false, 1);
      checkBasicConstraints(sequence([FALSE, ONE]), false, 1);
    });

    it('should not read malformed basicConstraints as a CA', function() {
      [
        // other classes with the tag number of BOOLEAN
        sequence([create(ASN1.Type.BOOLEAN, '\xff', CONTEXT)]),
        sequence([create(ASN1.Type.BOOLEAN, '\xff', ASN1.Class.APPLICATION)]),
        sequence([create(ASN1.Type.BOOLEAN, '\xff', ASN1.Class.PRIVATE)]),
        // not a SEQUENCE
        ASN1.create(UNIVERSAL, ASN1.Type.SET, true, [TRUE]),
        ASN1.create(CONTEXT, ASN1.Type.SEQUENCE, true, [TRUE]),
        TRUE,
        // not one byte
        sequence([create(ASN1.Type.BOOLEAN, '')]),
        sequence([create(ASN1.Type.BOOLEAN, '\xff\xff')]),
        sequence([ASN1.create(UNIVERSAL, ASN1.Type.BOOLEAN, true, [TRUE])]),
        // pathLenConstraint is not an INTEGER
        sequence([TRUE, create(ASN1.Type.INTEGER, '\x01', CONTEXT)]),
        sequence([TRUE, create(ASN1.Type.OCTETSTRING, '\x01')]),
        sequence([TRUE, create(ASN1.Type.INTEGER, '')])
      ].forEach(function(value) {
        checkBasicConstraints(value, false);
      });
      // other values
      checkBasicConstraints(sequence([TRUE, ONE, ONE]), false, 1);
      checkBasicConstraints(sequence([ONE, TRUE]), false, 1);
    });

    it('should only read alternative names with a valid class', function() {
      var ext = parse('subjectAltName', sequence([
        create(2, 'a.test', CONTEXT), create(2, 'b.test')]));
      ASSERT.deepEqual(ext.altNames, [{type: 2, value: 'a.test'}]);
    });

    it('should only read OIDs in extKeyUsage', function() {
      var serverAuth = ASN1.oidToDer(PKI.oids.serverAuth).getBytes();
      var clientAuth = ASN1.oidToDer(PKI.oids.clientAuth).getBytes();
      var ext = parse('extKeyUsage', sequence([
        create(ASN1.Type.OID, serverAuth),
        create(ASN1.Type.OID, clientAuth, CONTEXT)]));
      ASSERT.strictEqual(ext.serverAuth, true);
      ASSERT.ok(!('clientAuth' in ext));
    });

    it('should reject a critical flag that is not a BOOLEAN', function() {
      ASSERT.strictEqual(
        parse('basicConstraints', sequence([]), TRUE).critical, true);
      ASSERT.strictEqual(
        parse('basicConstraints', sequence([]), FALSE).critical, false);
      // not one byte, so not FALSE
      ASSERT.strictEqual(parse('basicConstraints', sequence([]),
        create(ASN1.Type.BOOLEAN, '\x00\xff')).critical, true);
      ASSERT.throws(function() {
        parse('basicConstraints', sequence([]),
          create(ASN1.Type.BOOLEAN, '\x00', CONTEXT));
      }, /Extension value is not an OCTET STRING/);
    });
  });

  describe('names with characters above 0xFF', function() {
    // see GHSA-v27q-xm59-5w47 and PoC in /tests/pocs/
    var privateKey = PKI.privateKeyFromPem(_pem.privateKey);
    var publicKey = PKI.publicKeyFromPem(_pem.publicKey);

    // returns the certificate after a round trip through PEM
    function _issue(attr, extensions) {
      var cert = PKI.createCertificate();
      cert.publicKey = publicKey;
      cert.setSubject([attr]);
      cert.setIssuer([attr]);
      cert.setExtensions(extensions || []);
      cert.sign(privateKey, MD.sha256.create());
      cert = PKI.certificateFromPem(PKI.certificateToPem(cert));
      ASSERT.ok(cert.verify(cert));
      return cert;
    }

    function _commonName(value, type) {
      var attr = {name: 'commonName', value: value};
      if(type !== undefined) {
        attr.valueTagClass = type;
      }
      return _issue(attr).subject.getField('CN');
    }

    it('should encode a subject and issuer as UTF8Strings', function() {
      // this was signed as 'admin'
      [undefined, ASN1.Type.PRINTABLESTRING, ASN1.Type.UTF8].forEach(
        function(type) {
          var cn = _commonName('adm\u0169n', type);
          ASSERT.equal(cn.valueTagClass, ASN1.Type.UTF8);
          ASSERT.equal(UTIL.decodeUtf8(cn.value), 'adm\u0169n');
        });
    });

    it('should not change the encoding of other names', function() {
      var cn = _commonName('admin');
      ASSERT.equal(cn.valueTagClass, ASN1.Type.PRINTABLESTRING);
      ASSERT.equal(cn.value, 'admin');
      cn = _commonName('adm\u00e9n');
      ASSERT.equal(cn.valueTagClass, ASN1.Type.PRINTABLESTRING);
      ASSERT.equal(cn.value, 'adm\u00e9n');
      cn = _commonName('adm\u0169n', ASN1.Type.BMPSTRING);
      ASSERT.equal(cn.valueTagClass, ASN1.Type.BMPSTRING);
      ASSERT.equal(cn.value, 'adm\u0169n');
    });

    it('should encode alternative names as UTF-8', function() {
      var altNames = [
        {type: 2, value: 'adm\u0169n.test'},
        {type: 6, value: 'https://adm\u0169n.test/'},
        {type: 2, value: 'admin.test'},
        {type: 7, ip: '127.0.0.1'}
      ];
      ['subjectAltName', 'issuerAltName'].forEach(function(name) {
        var parsed = _issue({name: 'commonName', value: 'a'},
          [{name: name, altNames: altNames}]).getExtension(name).altNames;
        ASSERT.equal(parsed[0].value, 'adm\xc5\xa9n.test');
        ASSERT.equal(parsed[1].value, 'https://adm\xc5\xa9n.test/');
        ASSERT.equal(parsed[2].value, 'admin.test');
        ASSERT.equal(parsed[3].ip, '127.0.0.1');
      });

      var ext = _issue({name: 'commonName', value: 'a'}, [{
        name: 'cRLDistributionPoints', altNames: [altNames[1]]
      }]).getExtension('cRLDistributionPoints');
      ASSERT.ok(ext.value.indexOf('https://adm\xc5\xa9n.test/') !== -1);
    });
  });

  describe('signed bytes', function() {
    // see GHSA-4f24-j528-49r3 and PoC in /tests/pocs/
    var privateKey = PKI.privateKeyFromPem(_pem.privateKey);
    var ca = _create('01', 'ca');
    var leaf = _create('05', 'leaf');
    var store = PKI.createCaStore([ca]);

    function _create(serialNumber, name) {
      var cert = PKI.createCertificate();
      cert.publicKey = PKI.publicKeyFromPem(_pem.publicKey);
      cert.serialNumber = serialNumber;
      cert.validity.notBefore = new Date(Date.UTC(2020, 0, 1));
      cert.validity.notAfter = new Date(Date.UTC(2049, 0, 1));
      cert.setSubject([{name: 'commonName', value: name}]);
      cert.setIssuer([{name: 'commonName', value: 'ca'}]);
      cert.setExtensions([{name: 'basicConstraints', cA: name === 'ca'}]);
      cert.sign(privateKey, MD.sha256.create());
      return PKI.certificateFromPem(PKI.certificateToPem(cert));
    }

    function _toDer(obj) {
      return ASN1.toDer(obj).getBytes();
    }

    // a SEQUENCE with a two byte length
    function _sequence(der) {
      return '\x30\x82' +
        String.fromCharCode(der.length >> 8, der.length & 0xFF) + der;
    }

    // replaces parts of the DER of the leaf, optionally with a new signature
    function _edit(tbsEdits, algorithm, sign) {
      var parts = PKI.certificateToAsn1(leaf).value;
      var tbs = _sequence(parts[0].value.map(function(obj, i) {
        return i in tbsEdits ? tbsEdits[i] : _toDer(obj);
      }).join(''));
      var signature = _toDer(parts[2]);
      if(sign) {
        var md = MD.sha256.create();
        md.update(tbs);
        signature = _toDer(ASN1.create(
          ASN1.Class.UNIVERSAL, ASN1.Type.BITSTRING, false,
          '\x00' + privateKey.sign(md)));
      }
      return _sequence(tbs + (algorithm || _toDer(parts[1])) + signature);
    }

    // verifies a certificate with and without a hash from when it was parsed
    function _verify(der, options) {
      var results = [false, true].map(function(computeHash) {
        var cert = PKI.certificateFromAsn1(
          ASN1.fromDer(der, options), computeHash);
        var verified = ca.verify(cert);
        try {
          ASSERT.equal(PKI.verifyCertificateChain(store, [cert]), verified);
        } catch(e) {
          ASSERT.equal(e.error, PKI.certificateError.bad_certificate);
          ASSERT.equal(verified, false);
        }
        return verified;
      });
      ASSERT.equal(results[0], results[1]);
      return results[0];
    }

    it('should reject certificates encoded in another way', function() {
      ASSERT.equal(_verify(_edit({})), true);
      [
        // version 2 as 0002
        {0: '\xa0\x04\x02\x02\x00\x02'},
        // serial number 05 as 0005 and 000005
        {1: '\x02\x02\x00\x05'},
        {1: '\x02\x03\x00\x00\x05'},
        // length 1 as 81 01
        {1: '\x02\x81\x01\x05'}
      ].forEach(function(edits) {
        ASSERT.equal(_verify(_edit(edits)), false);
        ASSERT.equal(_verify(_edit(edits), {strict: false}), false);
      });
      // indefinite length subject
      var subject = _toDer(PKI.certificateToAsn1(leaf).value[0].value[5]);
      subject = '\x30\x80' + subject.slice(2) + '\x00\x00';
      ASSERT.equal(_verify(_edit({5: subject})), false);
    });

    it('should accept signatures of the received bytes', function() {
      ASSERT.equal(
        _verify(_edit({1: '\x02\x02\x00\x05'}, null, true)), true);
      ASSERT.equal(
        _verify(_edit({1: '\x02\x81\x01\x05'}, null, true)), true);
    });

    it('should use the changed values of ASN.1 objects', function() {
      var obj = ASN1.fromDer(_toDer(PKI.certificateToAsn1(leaf)));
      obj.value[0].value[1].value = '\x06';
      var cert = PKI.certificateFromAsn1(obj);
      ASSERT.equal(cert.serialNumber, '06');
      ASSERT.equal(ca.verify(cert), false);

      // changed and signed again
      var md = MD.sha256.create();
      md.update(_toDer(obj.value[0]));
      obj.value[2].bitStringContents = '\x00' + privateKey.sign(md);
      ASSERT.equal(ca.verify(PKI.certificateFromAsn1(obj)), true);
    });

    it('should reject different signature algorithms', function() {
      function _algorithm(oid, params) {
        return _toDer(ASN1.create(
          ASN1.Class.UNIVERSAL, ASN1.Type.SEQUENCE, true, [
            ASN1.create(ASN1.Class.UNIVERSAL, ASN1.Type.OID, false,
              ASN1.oidToDer(PKI.oids[oid]).getBytes())
          ].concat(params)));
      }
      var NULL = ASN1.create(ASN1.Class.UNIVERSAL, ASN1.Type.NULL, false, '');
      var other = ASN1.create(
        ASN1.Class.UNIVERSAL, ASN1.Type.OCTETSTRING, false, 'a');
      ASSERT.equal(_verify(_edit(
        {}, _algorithm('sha256WithRSAEncryption', [NULL]))), true);
      ASSERT.equal(_verify(_edit(
        {}, _algorithm('sha256WithRSAEncryption', [other]))), false);
      ASSERT.equal(_verify(_edit(
        {}, _algorithm('sha256WithRSAEncryption', []))), false);
      // signed, but for another algorithm
      ASSERT.equal(_verify(_edit(
        {2: _algorithm('sha1WithRSAEncryption', [NULL])}, null, true)), false);

      // a new signature sets both
      var cert = PKI.certificateFromAsn1(ASN1.fromDer(_edit(
        {}, _algorithm('sha256WithRSAEncryption', [other]))));
      ASSERT.equal(cert.siginfo.algorithmsDiffer, true);
      cert.sign(privateKey, MD.sha256.create());
      ASSERT.equal(ca.verify(cert), true);
    });
  });

  describe('deprecated extensions', function() {
    // see GHSA-h8ww-46r2-w2qh
    var NULL = '\x05\x00';

    function _create(extensions) {
      var cert = PKI.createCertificate();
      cert.extensions = extensions;
      return cert;
    }

    it('should prefer current extensions by name', function() {
      // name, current OID, deprecated OIDs
      [
        ['authorityKeyIdentifier', 35, [1]],
        ['certificatePolicies', 32, [3]],
        ['subjectAltName', 17, [7]],
        ['issuerAltName', 18, [8]],
        ['basicConstraints', 19, [10, 13]],
        ['nameConstraints', 30, [11]],
        ['policyConstraints', 36, [12, 34]],
        ['cRLDistributionPoints', 31, [25]],
        ['issuingDistributionPoint', 28, [26]]
      ].forEach(function(test) {
        var name = test[0];
        var current = {id: '2.5.29.' + test[1], name: name, value: NULL};
        test[2].forEach(function(arc) {
          var old = {id: '2.5.29.' + arc, name: name, value: NULL};
          ASSERT.equal(PKI.oids[old.id], name);
          ASSERT.equal(PKI.oids[current.id], name);
          var cert = _create([old, current]);
          ASSERT.equal(cert.getExtension(name), current);
          ASSERT.equal(cert.getExtension({name: name}), current);
          ASSERT.equal(
            cert.getExtension({id: current.id, name: name}), current);
          ASSERT.equal(_create([current, old]).getExtension(name), current);
          // deprecated extensions are still found
          ASSERT.equal(cert.getExtension({id: old.id}), old);
          ASSERT.equal(_create([old]).getExtension(name), old);
        });
      });
    });

    it('should return the first matching extension', function() {
      var first = {id: '1.2.3.4', name: 'a', value: NULL};
      var second = {id: '1.2.3.5', name: 'a', value: NULL};
      var cert = _create([first, second]);
      ASSERT.equal(cert.getExtension('a'), first);
      ASSERT.equal(cert.getExtension({id: '1.2.3.5'}), second);
      ASSERT.equal(cert.getExtension('b'), null);
      ASSERT.equal(cert.getExtension({id: '1.2.3.6'}), null);
    });

    it('should match both an id and a name', function() {
      var name = 'basicConstraints';
      var old = {id: '2.5.29.10', name: name, value: NULL};
      var other = {id: '1.2.3.4', value: NULL};
      var cert = _create([old, other]);
      ASSERT.equal(cert.getExtension({id: '2.5.29.19', name: name}), null);
      ASSERT.equal(cert.getExtension({id: old.id, name: 'keyUsage'}), null);
      ASSERT.equal(cert.getExtension({id: old.id, name: name}), old);
      // an extension without a name
      ASSERT.equal(cert.getExtension({id: other.id, name: 'a'}), other);
    });
  });

  describe('malformed IP addresses', function() {
    ['subjectAltName', 'cRLDistributionPoints'].forEach(function(name) {
      it('should not be used in ' + name, function() {
        ['1.2.3.4evil', '1.2.3.256', '1::2::3', '12345::1'].forEach(
          function(ip) {
            ASSERT.throws(function() {
              PKI.createCertificate().setExtensions([{
                name: name,
                altNames: [{type: 7, ip: ip}]
              }]);
            }, /not a valid IPv4 or IPv6 address/, ip);
          });
      });
    });
  });

  describe('unique IDs', function() {
    // writes and reads a certificate; change() can change its TBSCertificate
    function _read(change, subjectId) {
      var key = PKI.privateKeyFromPem(_pem.privateKey);
      var cert = PKI.createCertificate();
      cert.publicKey = PKI.publicKeyFromPem(_pem.publicKey);
      cert.setSubject([{name: 'commonName', value: 'a'}], subjectId);
      cert.setIssuer([{name: 'commonName', value: 'a'}]);
      cert.setExtensions([{name: 'basicConstraints', cA: true}]);
      cert.sign(key, MD.sha256.create());
      var obj = PKI.certificateToAsn1(cert);
      if(change) {
        change(obj.value[0].value);
        obj.value[2].value = '\x00' + key.sign(MD.sha256.create().update(
          ASN1.toDer(obj.value[0]).getBytes()));
      }
      return PKI.certificateFromAsn1(ASN1.fromDer(ASN1.toDer(obj)));
    }

    // creates an ID as in RFC 5280
    function _id(type, hex) {
      return ASN1.create(ASN1.Class.CONTEXT_SPECIFIC, type, false,
        UTIL.hexToBytes(hex));
    }

    function _check(cert, issuerId, subjectId) {
      ASSERT.strictEqual(cert.issuer.uniqueId, issuerId);
      ASSERT.strictEqual(cert.subject.uniqueId, subjectId);
      ASSERT.strictEqual(cert.getExtension('basicConstraints').cA, true);
      ASSERT.ok(cert.verify(cert));
      // kept when it's written again
      ASSERT.ok(cert.verify(
        PKI.certificateFromPem(PKI.certificateToPem(cert))));
    }

    it('should be read, with the extensions after them', function() {
      _check(_read(), undefined, undefined);
      _check(_read(function(tbs) {
        tbs.splice(7, 0, _id(1, '006162'));
      }), 'ab', undefined);
      _check(_read(function(tbs) {
        tbs.splice(7, 0, _id(2, '006364'));
      }), undefined, 'cd');
      _check(_read(function(tbs) {
        tbs.splice(7, 0, _id(1, '006162'), _id(2, '006364'));
      }), 'ab', 'cd');
      // written by forge, also one that is ASN.1
      _check(_read(null, 'ab'), undefined, 'ab');
      _check(_read(null, '\x05\x00'), undefined, '\x05\x00');
    });

    it('should be ignored if they are not supported', function() {
      ['', '00', '0460'].forEach(function(hex) {
        _check(_read(function(tbs) {
          tbs.splice(7, 0, _id(2, hex));
        }), undefined, undefined);
      });
    });

    it('should reject other elements before or after the extensions',
      function() {
        [
          function(tbs) {
            tbs.splice(7, 0, _id(4, '006162'));
          },
          function(tbs) {
            tbs.splice(7, 0, _id(2, '006162'), _id(1, '006162'));
          },
          function(tbs) {
            tbs.push(_id(2, '006162'));
          },
          function(tbs) {
            tbs.push(tbs[7]);
          },
          function(tbs) {
            tbs[7] = _id(3, '3000');
          }
        ].forEach(function(change) {
          ASSERT.throws(function() {
            _read(change);
          }, /TBSCertificate has unexpected elements/);
        });
      });
  });

  describe('extensions used for several certificates', function() {
    // see PR #1183
    function _create(publicKey, extensions) {
      var cert = PKI.createCertificate();
      cert.publicKey = publicKey;
      cert.setSubject([{name: 'commonName', value: 'a'}]);
      cert.setIssuer([{name: 'commonName', value: 'a'}]);
      cert.setExtensions(extensions);
      cert.sign(PKI.privateKeyFromPem(_pem.privateKey), MD.sha256.create());
      return PKI.certificateFromPem(PKI.certificateToPem(cert));
    }

    it('should have the values of each certificate', function() {
      var publicKey = PKI.publicKeyFromPem(_pem.publicKey);
      var other = PKI.setRsaPublicKey(publicKey.n, publicKey.n);
      var extensions = [{name: 'subjectKeyIdentifier'}, {
        name: 'subjectAltName', altNames: [{type: 2, value: 'one.test'}]
      }];
      var one = _create(publicKey, extensions);
      extensions[1].altNames = [{type: 2, value: 'two.test'}];
      var two = _create(other, extensions);
      [one, two].forEach(function(cert) {
        ASSERT.ok(cert.verifySubjectKeyIdentifier());
      });
      ASSERT.equal(
        one.getExtension('subjectAltName').altNames[0].value, 'one.test');
      ASSERT.equal(
        two.getExtension('subjectAltName').altNames[0].value, 'two.test');
    });

    it('should not be changed', function() {
      var extensions = [{name: 'basicConstraints', cA: true}];
      _create(PKI.publicKeyFromPem(_pem.publicKey), extensions);
      ASSERT.deepEqual(extensions, [{name: 'basicConstraints', cA: true}]);
    });
  });

  describe('unused bits of flags', function() {
    // see issue #1177
    // gets an extension of a parsed certificate with the given value
    function _parse(name, hex) {
      var cert = PKI.createCertificate();
      cert.publicKey = PKI.publicKeyFromPem(_pem.publicKey);
      cert.setSubject([{name: 'commonName', value: 'a'}]);
      cert.setIssuer([{name: 'commonName', value: 'a'}]);
      cert.setExtensions([{id: PKI.oids[name], value: UTIL.hexToBytes(hex)}]);
      cert.sign(PKI.privateKeyFromPem(_pem.privateKey), MD.sha256.create());
      return PKI.certificateFromPem(
        PKI.certificateToPem(cert)).getExtension(name);
    }

    function _getFlags(name, hex) {
      var ext = _parse(name, hex);
      return Object.keys(ext).filter(function(key) {
        return ext[key] === true;
      }).join();
    }

    it('should ignore unused bits of keyUsage', function() {
      ASSERT.equal(_getFlags('keyUsage', '030207ff'), 'digitalSignature');
      ASSERT.equal(_getFlags('keyUsage', '030206c0'),
        'digitalSignature,nonRepudiation');
      ASSERT.equal(_getFlags('keyUsage', '03020204'), 'keyCertSign');
      ASSERT.equal(_getFlags('keyUsage', '03020304'), '');
      ASSERT.equal(_getFlags('keyUsage', '03020106'), 'keyCertSign,cRLSign');
      // only the last byte has unused bits
      ASSERT.equal(_getFlags('keyUsage', '0303070480'),
        'keyCertSign,decipherOnly');
      ASSERT.equal(_getFlags('keyUsage', '030307047f'), 'keyCertSign');
      // no flags, and an invalid number of unused bits
      ASSERT.equal(_getFlags('keyUsage', '030100'), '');
      ASSERT.equal(_getFlags('keyUsage', '030208ff'), '');
      // not a BIT STRING
      ASSERT.equal(_getFlags('keyUsage', '83020080'), '');
      ASSERT.equal(_getFlags('keyUsage', '04020080'), '');
    });

    it('should read or refuse all other flags', function() {
      // the bits 0500 are also an ASN.1 NULL value
      ASSERT.equal(
        _getFlags('keyUsage', '0303000500'), 'keyCertSign,encipherOnly');
      ASSERT.equal(_getFlags('nsCertType', '0303000500'), 'sslCA,objCA');
      ['keyUsage', 'nsCertType'].forEach(function(name) {
        ASSERT.throws(function() {
          // a constructed BIT STRING
          _parse(name, '230403020106');
        }, /Invalid (keyUsage|nsCertType) extension/);
      });
    });

    it('should ignore unused bits of nsCertType', function() {
      ASSERT.equal(_getFlags('nsCertType', '030206ff'), 'client,server');
      ASSERT.equal(_getFlags('nsCertType', '03020204'), 'sslCA');
    });

    it('should not let a CA use an unused keyCertSign bit', function() {
      var error = PKI.certificateError.bad_certificate;
      function _verify(hex) {
        return verifyBasicConstraintsChain([[
          {name: 'basicConstraints', cA: true},
          {id: PKI.oids.keyUsage, value: UTIL.hexToBytes(hex)}
        ]]);
      }
      ASSERT.equal(_verify('03020204'), true);
      ASSERT.throws(function() {
        _verify('030207ff');
      }, function(e) {
        return e.error === error;
      });
    });
  });

  describe('invalid validity dates', function() {
    // see issue #1177
    // creates a self-signed certificate with the given ASN.1 dates
    function _verify(notBefore, notAfter, options) {
      var privateKey = PKI.privateKeyFromPem(_pem.privateKey);
      var cert = PKI.createCertificate();
      cert.publicKey = PKI.publicKeyFromPem(_pem.publicKey);
      cert.setSubject([{name: 'commonName', value: 'a'}]);
      cert.setIssuer([{name: 'commonName', value: 'a'}]);
      cert.sign(privateKey, MD.sha256.create());
      var obj = PKI.certificateToAsn1(cert);
      var tbs = obj.value[0];
      var dates = [notBefore, notAfter];
      for(var i = 0; i < tbs.value.length; ++i) {
        var validity = tbs.value[i].value;
        if(validity.length === 2 &&
          validity[0].type === ASN1.Type.UTCTIME) {
          for(var j = 0; j < 2; ++j) {
            validity[j] = ASN1.create(ASN1.Class.UNIVERSAL,
              dates[j].length > 13 || dates[j] === 'Zulu' ?
                ASN1.Type.GENERALIZEDTIME : ASN1.Type.UTCTIME,
              false, dates[j]);
          }
        }
      }
      var md = MD.sha256.create();
      md.update(ASN1.toDer(tbs).getBytes());
      obj.value[2].value = '\x00' + privateKey.sign(md);
      cert = PKI.certificateFromAsn1(
        ASN1.fromDer(ASN1.toDer(obj).getBytes()));
      try {
        return PKI.verifyCertificateChain(
          PKI.createCaStore([cert]), [cert], options);
      } catch(e) {
        return e.error;
      }
    }

    it('should reject dates that can not be parsed', function() {
      var error = PKI.certificateError.bad_certificate;
      ASSERT.equal(_verify('200101000000Z', 'Z'), error);
      ASSERT.equal(_verify('Z', '20990101000000Z'), error);
      ASSERT.equal(_verify('200101000000Z', 'Zulu'), error);
      ASSERT.equal(_verify('200101000000Z', 'notatimeZ'), error);
      // out of range
      ASSERT.equal(_verify('200101000000Z', '20991301000000Z'), error);
      ASSERT.equal(_verify('200230000000Z', '20990101000000Z'), error);
      // not checked if validity checks are disabled
      ASSERT.equal(
        _verify('200101000000Z', 'Z', {validityCheckDate: null}), true);
    });

    it('should accept other dates', function() {
      ASSERT.equal(_verify('200101000000Z', '20990101000000Z'), true);
      ASSERT.equal(_verify('2001010000Z', '99991231235959Z'), true);
      ASSERT.equal(_verify('200101000000Z', '210101000000Z'),
        PKI.certificateError.certificate_expired);
    });
  });

  describe('issuer from the CA store', function() {
    var CA = [
      {name: 'basicConstraints', cA: true},
      {name: 'keyUsage', keyCertSign: true}
    ];
    var ROOT0 = [
      {name: 'basicConstraints', cA: true, pathLenConstraint: 0},
      {name: 'keyUsage', keyCertSign: true}
    ];

    function issue(subject, issuer, extensions) {
      var cert = PKI.createCertificate();
      cert.publicKey = PKI.publicKeyFromPem(_pem.publicKey);
      cert.serialNumber = '01';
      cert.validity.notBefore = new Date(2020, 0, 1);
      cert.validity.notAfter = new Date(2030, 0, 1);
      cert.setSubject([{name: 'commonName', value: subject}]);
      cert.setIssuer([{name: 'commonName', value: issuer}]);
      cert.setExtensions(extensions);
      cert.sign(PKI.privateKeyFromPem(_pem.privateKey), MD.sha256.create());
      return PKI.certificateFromPem(PKI.certificateToPem(cert));
    }

    function verify(store, chain, callback) {
      return PKI.verifyCertificateChain(PKI.createCaStore(store), chain, {
        validityCheckDate: new Date(2025, 0, 1),
        verify: callback
      });
    }

    function checkError(regex) {
      return function(err) {
        return regex.test(err.message) &&
          err.error === PKI.certificateError.bad_certificate;
      };
    }

    it('should reject issuers that are not a CA', function() {
      var leaf = issue('leaf', 'root', []);
      [
        [{name: 'basicConstraints', cA: false}],
        [{name: 'basicConstraints', cA: true},
          {name: 'keyUsage', digitalSignature: true}],
        [{name: 'keyUsage', digitalSignature: true}]
      ].forEach(function(extensions) {
        ['root', 'other'].forEach(function(issuer) {
          var root = issue('root', issuer, extensions);
          ASSERT.throws(function() {
            verify([root], [leaf]);
          }, checkError(/issuer in the CA store is not a CA/));
          // also if it is in the chain
          ASSERT.throws(function() {
            verify([root], [leaf, root]);
          }, checkError(/not a CA|keyUsage or basicConstraints/));
        });
      });
    });

    it('should enforce the pathLenConstraint of issuers', function() {
      var root = issue('root', 'root', ROOT0);
      var ca = issue('ca', 'root', CA);
      var leaf = issue('leaf', 'ca', []);
      ASSERT.throws(function() {
        verify([root], [leaf, ca]);
      }, checkError(/pathLenConstraint violated/));

      // within the limit
      ASSERT.equal(verify([root], [issue('leaf', 'root', [])]), true);
      ASSERT.equal(verify([root], [ca]), true);
      root = issue('root', 'root', [
        {name: 'basicConstraints', cA: true, pathLenConstraint: 1}]);
      ASSERT.equal(verify([root], [leaf, ca]), true);
    });

    it('should not count self-issued certificates', function() {
      // such as for a key rollover
      var root = issue('root', 'root', ROOT0);
      var rollover = issue('root', 'root', CA);
      ASSERT.equal(
        verify([root], [issue('leaf', 'root', []), rollover]), true);
    });

    it('should accept issuers without the extensions', function() {
      var leaf = issue('leaf', 'root', []);
      ASSERT.equal(verify([issue('root', 'root', [])], [leaf]), true);
      ASSERT.equal(verify([issue('root', 'root', [
        {name: 'keyUsage', keyCertSign: true}])], [leaf]), true);
      ASSERT.equal(verify([issue('root', 'root', [
        {name: 'basicConstraints', cA: true}])], [leaf]), true);
    });

    it('should accept certificates that are in the CA store', function() {
      var EE = [{name: 'basicConstraints', cA: false}];
      var self = issue('self', 'self', EE);
      ASSERT.equal(verify([self], [self]), true);
      var leaf = issue('leaf', 'self', EE);
      ASSERT.equal(verify([self, leaf], [leaf]), true);
    });

    it('should try all issuers with the same name', function() {
      var root0 = issue('root', 'root', ROOT0);
      var root = issue('root', 'root', CA);
      var chain = [issue('leaf', 'ca', []), issue('ca', 'root', CA)];
      ASSERT.equal(verify([root0, root], chain), true);
      ASSERT.equal(verify([root, root0], chain), true);
      ASSERT.throws(function() {
        verify([root0, root0], chain);
      }, checkError(/pathLenConstraint violated/));
    });

    it('should report the error for the last certificate', function() {
      var chain = [issue('leaf', 'ca', []), issue('ca', 'root', CA)];
      var calls = [];
      ASSERT.equal(verify([issue('root', 'root', ROOT0)], chain,
        function(verified, depth, certs) {
          calls.push([verified, depth, certs.length]);
          return true;
        }), true);
      ASSERT.deepEqual(calls, [
        [PKI.certificateError.bad_certificate, 1, 2],
        [true, 0, 2]
      ].reverse());
    });
  });

  describe('nameConstraints', function() {
    var keys = {
      privateKey: PKI.privateKeyFromPem(_pem.privateKey),
      publicKey: PKI.publicKeyFromPem(_pem.publicKey)
    };
    var serialNumber = 0;

    // creates a certificate, round-tripped through PEM unless options.raw
    // options: subject, issuer (attribute arrays), ca, extensions, raw
    function issue(options) {
      var cert = PKI.createCertificate();
      cert.publicKey = keys.publicKey;
      cert.serialNumber = '0' + (++serialNumber);
      cert.validity.notBefore = new Date();
      cert.validity.notAfter = new Date();
      cert.validity.notAfter.setFullYear(
        cert.validity.notBefore.getFullYear() + 1);
      cert.setSubject(options.subject);
      cert.setIssuer(options.issuer);
      var extensions = (options.extensions || []).slice();
      if(options.ca) {
        extensions.push(
          {name: 'basicConstraints', cA: true},
          {name: 'keyUsage', keyCertSign: true, cRLSign: true});
      }
      cert.setExtensions(extensions);
      cert.sign(keys.privateKey, MD.sha256.create());
      if(options.raw) {
        return cert;
      }
      return PKI.certificateFromPem(PKI.certificateToPem(cert));
    }

    function dn(cn, o) {
      var attrs = [];
      if(o) {
        attrs.push({name: 'organizationName', value: o});
      }
      attrs.push({name: 'commonName', value: cn});
      return attrs;
    }

    // GeneralName: type 4 takes an attribute array, 7 takes [ip, mask]
    function generalName(type, value) {
      if(type === 4) {
        var tmp = PKI.createCertificate();
        tmp.setSubject(value);
        return ASN1.create(ASN1.Class.CONTEXT_SPECIFIC, 4, true, [
          PKI.distinguishedNameToAsn1(tmp.subject)]);
      }
      if(type === 7) {
        value = UTIL.bytesFromIP(value[0]) + UTIL.bytesFromIP(value[1]);
      }
      if(type === 0) {
        // otherName: type-id OID, [0] EXPLICIT value
        return ASN1.create(ASN1.Class.CONTEXT_SPECIFIC, 0, true, [
          ASN1.create(ASN1.Class.UNIVERSAL, ASN1.Type.OID, false,
            ASN1.oidToDer('1.3.6.1.4.1.311.20.2.3').getBytes()),
          ASN1.create(ASN1.Class.CONTEXT_SPECIFIC, 0, true, [
            ASN1.create(ASN1.Class.UNIVERSAL, ASN1.Type.UTF8, false, value)
          ])
        ]);
      }
      return ASN1.create(ASN1.Class.CONTEXT_SPECIFIC, type, false, value);
    }

    // subtrees are [type, value] pairs
    function nameConstraints(permitted, excluded, critical) {
      function subtrees(tag, list) {
        var trees = [];
        for(var i = 0; i < list.length; ++i) {
          trees.push(ASN1.create(
            ASN1.Class.UNIVERSAL, ASN1.Type.SEQUENCE, true,
            [generalName(list[i][0], list[i][1])]));
        }
        return ASN1.create(ASN1.Class.CONTEXT_SPECIFIC, tag, true, trees);
      }
      var seq = [];
      if(permitted && permitted.length > 0) {
        seq.push(subtrees(0, permitted));
      }
      if(excluded && excluded.length > 0) {
        seq.push(subtrees(1, excluded));
      }
      return {
        id: '2.5.29.30',
        critical: !!critical,
        value: ASN1.create(ASN1.Class.UNIVERSAL, ASN1.Type.SEQUENCE, true, seq)
      };
    }

    function san(altNames) {
      return {name: 'subjectAltName', altNames: altNames};
    }

    var rootDn = dn('Root');
    var root = issue({subject: rootDn, issuer: rootDn, ca: true});
    var caStore = PKI.createCaStore([root]);

    // root -> intermediate (with the given extensions) -> leaf
    function verifyLeaf(caExtensions, leafSubject, leafExtensions, options) {
      var ca = issue({
        subject: dn('CA'), issuer: rootDn, ca: true, extensions: caExtensions
      });
      var leaf = issue({
        subject: leafSubject, issuer: dn('CA'), extensions: leafExtensions
      });
      return PKI.verifyCertificateChain(caStore, [leaf, ca], options);
    }

    function getError(fn) {
      try {
        fn();
      } catch(e) {
        return e;
      }
      throw new Error('Expected verification to fail.');
    }

    it('should parse permitted and excluded subtrees', function() {
      var cert = issue({
        subject: dn('CA'), issuer: rootDn, ca: true, extensions: [
          nameConstraints(
            [[2, '.example.com'], [7, ['10.0.0.0', '255.0.0.0']],
              [4, dn('x', 'Good').slice(0, 1)]],
            [[1, 'bad@example.com']])
        ]
      });
      var ext = cert.getExtension('nameConstraints');
      ASSERT.equal(ext.id, '2.5.29.30');
      ASSERT.equal(ext.permittedSubtrees.length, 3);
      ASSERT.deepEqual(
        {type: ext.permittedSubtrees[0].type,
          value: ext.permittedSubtrees[0].value},
        {type: 2, value: '.example.com'});
      ASSERT.equal(ext.permittedSubtrees[1].type, 7);
      ASSERT.equal(ext.permittedSubtrees[1].value.length, 8);
      ASSERT.equal(ext.permittedSubtrees[2].attributes[0].value, 'Good');
      ASSERT.equal(ext.excludedSubtrees.length, 1);
      ASSERT.equal(ext.excludedSubtrees[0].type, 1);
      ASSERT.equal(ext.excludedSubtrees[0].value, 'bad@example.com');
      ASSERT.equal(ext.unsupportedSubtreeRange, false);
    });

    it('should reject a dNSName outside a permitted subtree', function() {
      var err = getError(function() {
        verifyLeaf([nameConstraints([[2, '.example.com']])],
          dn('evil.com'), [san([{type: 2, value: 'evil.com'}])]);
      });
      ASSERT.equal(err.error, PKI.certificateError.bad_certificate);
      ASSERT.equal(err.message,
        'Certificate subject name is not permitted by a name constraint.');
      ASSERT.equal(err.nameValue, 'evil.com');
      ASSERT.equal(err.nameType, 'dNSName');
    });

    it('should accept a dNSName inside a permitted subtree', function() {
      ASSERT.equal(verifyLeaf([nameConstraints([[2, '.example.com']])],
        dn('www.example.com'), [san([{type: 2, value: 'www.example.com'}])]),
      true);
      // base without leading period matches itself and subdomains
      ASSERT.equal(verifyLeaf([nameConstraints([[2, 'example.com']])],
        dn('leaf'), [san([{type: 2, value: 'example.com'},
          {type: 2, value: 'a.b.EXAMPLE.com'}])]), true);
      // but not a name that only shares a suffix
      ASSERT.equal(getError(function() {
        verifyLeaf([nameConstraints([[2, 'example.com']])],
          dn('leaf'), [san([{type: 2, value: 'badexample.com'}])]);
      }).nameValue, 'badexample.com');
    });

    it('should support a critical nameConstraints extension', function() {
      ASSERT.equal(verifyLeaf(
        [nameConstraints([[2, '.example.com']], [], true)],
        dn('www.example.com'), [san([{type: 2, value: 'www.example.com'}])]),
      true);
      // deprecated 2.5.29.11 is still an unsupported critical extension
      var err = getError(function() {
        verifyLeaf([{id: '2.5.29.11', critical: true, value: ASN1.create(
          ASN1.Class.UNIVERSAL, ASN1.Type.SEQUENCE, true, [])}],
        dn('leaf'), []);
      });
      ASSERT.equal(err.error, PKI.certificateError.unsupported_certificate);
    });

    it('should reject a dNSName inside an excluded subtree', function() {
      var err = getError(function() {
        verifyLeaf([nameConstraints([], [[2, 'bad.example.com']])],
          dn('bad.example.com'), [san([{type: 2, value: 'bad.example.com'}])]);
      });
      ASSERT.equal(err.error, PKI.certificateError.bad_certificate);
      ASSERT.equal(err.message,
        'Certificate subject name is excluded by a name constraint.');
      ASSERT.equal(err.nameValue, 'bad.example.com');
      ASSERT.equal(verifyLeaf([nameConstraints([], [[2, 'bad.example.com']])],
        dn('good.example.com'), [san([{type: 2, value: 'good.example.com'}])]),
      true);
    });

    it('should check a subject emailAddress as an rfc822Name', function() {
      var subject = dn('leaf');
      subject.push({name: 'emailAddress', value: 'user@evil.com'});
      var err = getError(function() {
        verifyLeaf([nameConstraints([[1, 'example.com']])], subject, []);
      });
      ASSERT.equal(err.error, PKI.certificateError.bad_certificate);
      ASSERT.equal(err.nameValue, 'user@evil.com');
      ASSERT.equal(err.nameType, 'rfc822Name');

      subject = dn('leaf');
      subject.push({name: 'emailAddress', value: 'user@example.com'});
      ASSERT.equal(verifyLeaf([nameConstraints([[1, 'example.com']])],
        subject, [san([{type: 1, value: 'other@example.com'}])]), true);
      // host constraint does not include subdomains without a leading period
      ASSERT.equal(getError(function() {
        verifyLeaf([nameConstraints([[1, 'example.com']])], dn('leaf'),
          [san([{type: 1, value: 'user@mail.example.com'}])]);
      }).nameValue, 'user@mail.example.com');
      ASSERT.equal(verifyLeaf([nameConstraints([[1, '.example.com']])],
        dn('leaf'), [san([{type: 1, value: 'user@mail.example.com'}])]), true);
      // mailbox constraint
      ASSERT.equal(getError(function() {
        verifyLeaf([nameConstraints([], [[1, 'bad@example.com']])],
          dn('leaf'), [san([{type: 1, value: 'bad@EXAMPLE.com'}])]);
      }).message, 'Certificate subject name is excluded by a name constraint.');
    });

    it('should decode a subject emailAddress by its string type', function() {
      var excluded = [nameConstraints([], [[1, 'evil.com']])];

      function verify(type, value) {
        var subject = dn('leaf');
        subject.push(
          {name: 'emailAddress', valueTagClass: type, value: value});
        return verifyLeaf(excluded, subject, []);
      }

      function ucs4(str) {
        return str.replace(/[^]/g, '\x00\x00\x00$&');
      }

      [
        [ASN1.Type.IA5STRING, 'user@evil.com'],
        [ASN1.Type.UTF8, 'user@evil.com'],
        [ASN1.Type.BMPSTRING, 'user@evil.com'],
        // UniversalString
        [28, ucs4('user@evil.com')]
      ].forEach(function(args) {
        var err = getError(function() {
          verify(args[0], args[1]);
        });
        ASSERT.equal(err.error, PKI.certificateError.bad_certificate);
        ASSERT.equal(err.nameValue, 'user@evil.com');
      });
      ASSERT.equal(verify(28, ucs4('user@good.com')), true);

      // not a valid UniversalString
      var err = getError(function() {
        verify(28, ucs4('user@evil.com') + 'x');
      });
      ASSERT.equal(err.error, PKI.certificateError.unsupported_certificate);
      ASSERT.equal(err.nameType, 'rfc822Name');
    });

    it('should reject subject names in a constructed encoding', function() {
      // see GHSA-pwc2-g68w-mhw7
      // changes the last subject attribute to a constructed string of two
      // parts (not valid DER, but OpenSSL reads it), and signs the certificate
      function verifyConstructed(caExtensions, name, extensions) {
        var ca = issue({
          subject: dn('CA'), issuer: rootDn, ca: true, extensions: caExtensions
        });
        var cert = ASN1.fromDer(ASN1.toDer(PKI.certificateToAsn1(issue({
          subject: [{name: 'organizationName', value: 'Org'}, name],
          issuer: dn('CA'),
          extensions: extensions
        }))).getBytes());
        var tbs = cert.value[0];
        var value = tbs.value[5].value[1].value[0].value[1];
        value.value = [value.value.substr(0, 5), value.value.substr(5)].map(
          function(part) {
            return ASN1.create(ASN1.Class.UNIVERSAL, value.type, false, part);
          });
        value.constructed = value.composed = true;
        var md = MD.sha256.create();
        md.update(ASN1.toDer(tbs).getBytes());
        cert.value[2].value = '\x00' + keys.privateKey.sign(md);
        var leaf = PKI.certificateFromAsn1(
          ASN1.fromDer(ASN1.toDer(cert).getBytes()));
        ASSERT.ok(UTIL.isArray(leaf.subject.attributes[1].value));
        return PKI.verifyCertificateChain(caStore, [leaf, ca]);
      }

      function checkUnsupported(nameType, caExtension, name) {
        var err = getError(function() {
          verifyConstructed([caExtension], name, []);
        });
        ASSERT.equal(err.error, PKI.certificateError.unsupported_certificate);
        ASSERT.equal(err.nameType, nameType);
      }

      var email = {name: 'emailAddress', value: 'user@evil.com'};
      checkUnsupported(
        'rfc822Name', nameConstraints([[1, 'example.com']]), email);
      checkUnsupported(
        'rfc822Name', nameConstraints([], [[1, 'evil.com']]), email);
      var cn = {name: 'commonName', value: 'www.evil.com'};
      checkUnsupported(
        'dNSName', nameConstraints([[2, 'example.com']]), cn);
      checkUnsupported(
        'dNSName', nameConstraints([], [[2, 'evil.com']]), cn);

      // no constraint of that type
      ASSERT.equal(verifyConstructed(
        [nameConstraints([[2, 'example.com']])], email, []), true);
      ASSERT.equal(verifyConstructed(
        [nameConstraints([[1, 'example.com']])], cn, []), true);
      // the common name is not used if there are DNS names
      ASSERT.equal(verifyConstructed(
        [nameConstraints([[2, 'example.com']])], cn,
        [san([{type: 2, value: 'www.example.com'}])]), true);
    });

    it('should check the host of a uniformResourceIdentifier', function() {
      ASSERT.equal(verifyLeaf([nameConstraints([[6, '.example.com']])],
        dn('leaf'),
        [san([{type: 6, value: 'https://u@www.example.com:8443/x'}])]),
      true);
      ASSERT.equal(getError(function() {
        verifyLeaf([nameConstraints([[6, '.example.com']])], dn('leaf'),
          [san([{type: 6, value: 'https://evil.com/.example.com'}])]);
      }).nameType, 'uniformResourceIdentifier');
    });

    it('should check iPAddress subtrees', function() {
      var ext = [nameConstraints([[7, ['10.0.0.0', '255.0.0.0']]])];
      ASSERT.equal(verifyLeaf(ext, dn('leaf'),
        [san([{type: 7, ip: '10.1.2.3'}])]), true);
      var err = getError(function() {
        verifyLeaf(ext, dn('leaf'), [san([{type: 7, ip: '192.168.1.1'}])]);
      });
      ASSERT.equal(err.error, PKI.certificateError.bad_certificate);
      ASSERT.equal(err.nameValue, '192.168.1.1');
      ASSERT.equal(err.nameType, 'iPAddress');
      // an IPv6 address is not within an IPv4 permitted subtree
      ASSERT.equal(getError(function() {
        verifyLeaf(ext, dn('leaf'), [san([{type: 7, ip: '::1'}])]);
      }).nameType, 'iPAddress');
    });

    it('should check directoryName subtrees', function() {
      var ext = [nameConstraints([[4, [
        {name: 'organizationName', value: 'Good'}]]])];
      ASSERT.equal(verifyLeaf(ext, dn('leaf', 'Good'), []), true);
      var err = getError(function() {
        verifyLeaf(ext, dn('leaf', 'Evil'), []);
      });
      ASSERT.equal(err.error, PKI.certificateError.bad_certificate);
      ASSERT.equal(err.nameValue, 'O=Evil, CN=leaf');
      ASSERT.equal(err.nameType, 'directoryName');
    });

    it('should fail closed on unsupported subtrees of a name type',
      function() {
        var ext = [nameConstraints([[0, 'user@example.com'],
          [2, '.example.com']])];
        var err = getError(function() {
          verifyLeaf(ext, dn('leaf'), [san([
            {type: 0, value: [ASN1.create(ASN1.Class.UNIVERSAL,
              ASN1.Type.OID, false,
              ASN1.oidToDer('1.3.6.1.4.1.311.20.2.3').getBytes())]},
            {type: 2, value: 'www.example.com'}])]);
        });
        ASSERT.equal(err.error,
          PKI.certificateError.unsupported_certificate);
        ASSERT.equal(err.nameType, 'otherName');
        ASSERT.ok(err.message.indexOf('otherName') !== -1);
        // subtrees only apply to names of the same type
        ASSERT.equal(verifyLeaf(ext, dn('leaf'),
          [san([{type: 2, value: 'www.example.com'}])]), true);
      });

    it('should fail closed on subtrees with a maximum', function() {
      var subtree = ASN1.create(ASN1.Class.UNIVERSAL, ASN1.Type.SEQUENCE, true,
        [generalName(2, '.example.com'),
          ASN1.create(ASN1.Class.CONTEXT_SPECIFIC, 1, false,
            ASN1.integerToDer(1).getBytes())]);
      var ext = {id: '2.5.29.30', value: ASN1.create(
        ASN1.Class.UNIVERSAL, ASN1.Type.SEQUENCE, true, [
          ASN1.create(ASN1.Class.CONTEXT_SPECIFIC, 0, true, [subtree])])};
      var err = getError(function() {
        verifyLeaf([ext], dn('leaf'),
          [san([{type: 2, value: 'www.example.com'}])]);
      });
      ASSERT.equal(err.error, PKI.certificateError.unsupported_certificate);
      // not when there is no dNSName
      ASSERT.equal(verifyLeaf([ext], dn('leaf'),
        [san([{type: 7, ip: '10.0.0.1'}])]), true);
    });

    it('should skip self-issued intermediates but not others', function() {
      // root -> ca1 (constraints) -> ca1 (self-issued) -> ca2 -> leaf
      var ext = [nameConstraints([[4, [
        {name: 'organizationName', value: 'Good'}]]])];
      function chain(ca2Subject, leafSubject) {
        var ca1 = issue({
          subject: dn('CA1'), issuer: rootDn, ca: true, extensions: ext
        });
        var ca1self = issue({subject: dn('CA1'), issuer: dn('CA1'), ca: true});
        var ca2 = issue({subject: ca2Subject, issuer: dn('CA1'), ca: true});
        var leaf = issue({subject: leafSubject, issuer: ca2Subject});
        return [leaf, ca2, ca1self, ca1];
      }
      // ca1 is outside its own constraints and ca1self is self-issued
      ASSERT.equal(PKI.verifyCertificateChain(caStore,
        chain(dn('CA2', 'Good'), dn('leaf', 'Good'))), true);
      // ca2 is not self-issued so the constraints apply to it
      var depths = [];
      var err = getError(function() {
        PKI.verifyCertificateChain(caStore,
          chain(dn('CA2'), dn('leaf', 'Good')), function(vfd, depth) {
            if(vfd !== true) {
              depths.push(depth);
            }
            return vfd;
          });
      });
      ASSERT.equal(err.error, PKI.certificateError.bad_certificate);
      ASSERT.equal(err.nameValue, 'CN=CA2');
      ASSERT.deepEqual(depths, [1]);
    });

    it('should apply constraints of a trust anchor', function() {
      var anchorDn = dn('Anchor');
      var anchor = issue({
        subject: anchorDn, issuer: anchorDn, ca: true,
        extensions: [nameConstraints([[2, '.example.com']])]
      });
      var store = PKI.createCaStore([anchor]);
      var good = issue({subject: dn('leaf'), issuer: anchorDn,
        extensions: [san([{type: 2, value: 'www.example.com'}])]});
      var bad = issue({subject: dn('leaf'), issuer: anchorDn,
        extensions: [san([{type: 2, value: 'evil.com'}])]});
      ASSERT.equal(PKI.verifyCertificateChain(store, [good]), true);
      ASSERT.equal(getError(function() {
        PKI.verifyCertificateChain(store, [bad]);
      }).nameValue, 'evil.com');
      // also when the anchor is included in the chain
      ASSERT.equal(getError(function() {
        PKI.verifyCertificateChain(store, [bad, anchor]);
      }).nameValue, 'evil.com');
    });

    it('should apply constraints of a trust anchor to self-issued certificates',
      function() {
        // see GHSA-m29p-c7xq-xwj3 and PoC in /tests/pocs/
        var anchorDn = dn('Anchor');
        // the anchor's own name is outside its constraints
        var anchor = issue({
          subject: anchorDn, issuer: anchorDn, ca: true,
          extensions: [nameConstraints([[2, '.example.com']]),
            san([{type: 2, value: 'anchor.test'}])]
        });
        var store = PKI.createCaStore([anchor]);
        // self-issued CA certificate signed by the anchor (key rollover)
        var rollover = issue({subject: anchorDn, issuer: anchorDn, ca: true});
        var good = issue({subject: dn('leaf'), issuer: anchorDn,
          extensions: [san([{type: 2, value: 'www.example.com'}])]});
        var bad = issue({subject: dn('leaf'), issuer: anchorDn,
          extensions: [san([{type: 2, value: 'evil.com'}])]});
        ASSERT.equal(PKI.verifyCertificateChain(store, [good, rollover]), true);
        ASSERT.equal(getError(function() {
          PKI.verifyCertificateChain(store, [bad, rollover]);
        }).nameValue, 'evil.com');
        // final certificate with the anchor's name
        var badSelfIssued = issue({subject: anchorDn, issuer: anchorDn,
          extensions: [san([{type: 2, value: 'evil.com'}])]});
        ASSERT.equal(getError(function() {
          PKI.verifyCertificateChain(store, [badSelfIssued]);
        }).nameValue, 'evil.com');
        // the anchor itself is not checked against its own constraints
        ASSERT.equal(PKI.verifyCertificateChain(store, [anchor]), true);
        ASSERT.equal(PKI.verifyCertificateChain(store, [good, anchor]), true);
      });

    it('should enforce in-memory certificate extensions', function() {
      var ca = issue({
        subject: dn('CA'), issuer: rootDn, ca: true, raw: true,
        extensions: [nameConstraints([[2, '.example.com']])]
      });
      var leaf = issue({subject: dn('leaf'), issuer: dn('CA'), raw: true,
        extensions: [san([{type: 2, value: 'evil.com'}])]});
      ASSERT.equal(getError(function() {
        PKI.verifyCertificateChain(caStore, [leaf, ca]);
      }).nameValue, 'evil.com');
    });

    it('should let the verify callback override a violation', function() {
      ASSERT.equal(verifyLeaf([nameConstraints([[2, '.example.com']])],
        dn('leaf'), [san([{type: 2, value: 'evil.com'}])],
        {verify: function() {
          return true;
        }}), true);
    });

    // see GHSA-3cc4-3294-vgjf and PoC in /tests/pocs/
    it('should check host name common names of an end entity', function() {
      var ext = [nameConstraints([[2, '.example.com']])];
      // the PoC: no subjectAltName
      var err = getError(function() {
        verifyLeaf(ext, dn('evil.com'), []);
      });
      ASSERT.equal(err.error, PKI.certificateError.bad_certificate);
      ASSERT.equal(err.nameValue, 'evil.com');
      ASSERT.equal(err.nameType, 'dNSName');
      // a subjectAltName without a dNSName
      ASSERT.equal(getError(function() {
        verifyLeaf(ext, dn('evil.com'), [san([{type: 7, ip: '10.0.0.1'}])]);
      }).nameValue, 'evil.com');
      // every commonName
      ASSERT.equal(getError(function() {
        verifyLeaf(ext, [{name: 'commonName', value: 'www.example.com'},
          {name: 'commonName', value: 'a_b.evil.com'}], []);
      }).nameValue, 'a_b.evil.com');
      ASSERT.equal(getError(function() {
        verifyLeaf([nameConstraints([], [[2, 'bad.example.com']])],
          dn('bad.example.com'), []);
      }).message, 'Certificate subject name is excluded by a name constraint.');
      ASSERT.equal(verifyLeaf(ext, dn('www.example.com'), []), true);
      // not common names that are not host names
      ASSERT.equal(verifyLeaf(ext, dn('John Smith'), []), true);
      ASSERT.equal(verifyLeaf(ext, dn('evil'), []), true);
      ASSERT.equal(verifyLeaf(ext, dn('-evil.com'), []), true);
      ASSERT.equal(verifyLeaf(ext, dn('evil..com'), []), true);
      // not when there is a dNSName
      ASSERT.equal(verifyLeaf(ext, dn('evil.com'),
        [san([{type: 2, value: 'www.example.com'}])]), true);
      // not for CAs
      var anchorDn = dn('Anchor');
      var anchor = issue({
        subject: anchorDn, issuer: anchorDn, ca: true, extensions: ext
      });
      var ca = issue({subject: dn('evil.com'), issuer: anchorDn, ca: true});
      var leaf = issue({subject: dn('leaf'), issuer: dn('evil.com'),
        extensions: [san([{type: 2, value: 'www.example.com'}])]});
      ASSERT.equal(PKI.verifyCertificateChain(
        PKI.createCaStore([anchor]), [leaf, ca]), true);
    });

    it('should compare directoryNames ignoring case and spaces', function() {
      var ext = [nameConstraints([[4, [
        {name: 'organizationName', value: 'Good Inc'}]]])];
      ASSERT.equal(verifyLeaf(ext, dn('leaf', 'good inc'), []), true);
      ASSERT.equal(verifyLeaf(ext, dn('leaf', ' Good \t INC '), []), true);
      ASSERT.equal(getError(function() {
        verifyLeaf(ext, dn('leaf', 'Good Inc.'), []);
      }).nameType, 'directoryName');
      ASSERT.equal(getError(function() {
        verifyLeaf([nameConstraints([], [[4, [
          {name: 'organizationName', value: 'Evil'}]]])],
        dn('leaf', 'EVIL'), []);
      }).message, 'Certificate subject name is excluded by a name constraint.');
    });

    it('should compare directoryNames of different string types', function() {
      // see GHSA-fx9c-v7fv-x2gr
      // UniversalString (UCS-4) bytes of a string of BMP characters
      function ucs4(str) {
        var rval = '';
        for(var i = 0; i < str.length; ++i) {
          var c = str.charCodeAt(i);
          rval += '\x00\x00' + String.fromCharCode(c >> 8, c & 0xff);
        }
        return rval;
      }
      function org(value, type) {
        return [{name: 'organizationName', value: value, valueTagClass: type},
          {name: 'commonName', value: 'leaf'}];
      }
      function excluded(value) {
        return [nameConstraints([], [[4, [{
          name: 'organizationName', value: value, valueTagClass: ASN1.Type.UTF8
        }]]])];
      }
      var isExcluded = /excluded by a name constraint/;
      ASSERT.ok(isExcluded.test(getError(function() {
        verifyLeaf(excluded('Evil'), org(ucs4('Evil'), 28), []);
      }).message));
      ASSERT.ok(isExcluded.test(getError(function() {
        verifyLeaf(excluded('\u00c9vil'), org('\u00c9vil', ASN1.Type.BMPSTRING),
          []);
      }).message));
      // TeletexString, read as Latin-1
      ASSERT.ok(isExcluded.test(getError(function() {
        verifyLeaf(excluded('\u00c9vil'), org('\xc9vil', 20), []);
      }).message));
      ASSERT.ok(isExcluded.test(getError(function() {
        verifyLeaf(excluded('\u00c9vil'), org('\u00c9vil', ASN1.Type.UTF8),
          []);
      }).message));
      // values that can't be decoded fail closed
      ASSERT.equal(getError(function() {
        verifyLeaf(excluded('Evil'), org('\x00\x00\x00Evil', 28), []);
      }).error, PKI.certificateError.unsupported_certificate);
      ASSERT.equal(verifyLeaf([nameConstraints([], [[2, 'evil.com']])],
        org('\x00\x00\x00Evil', 28), []), true);
      // a host name common name in a UniversalString
      ASSERT.equal(getError(function() {
        verifyLeaf([nameConstraints([[2, '.example.com']])],
          [{name: 'commonName', value: ucs4('evil.com'), valueTagClass: 28}],
          []);
      }).nameValue, 'evil.com');
      // not a valid UniversalString, but applications see 'evil.com'
      var invalid = [
        {name: 'commonName', value: 'evil.com', valueTagClass: 28}];
      ASSERT.equal(getError(function() {
        verifyLeaf([nameConstraints([[2, '.example.com']])], invalid, []);
      }).nameValue, 'evil.com');
      ASSERT.equal(getError(function() {
        verifyLeaf([nameConstraints([], [[2, 'evil.com']])], invalid, []);
      }).nameValue, 'evil.com');
      // permitted names in other string types
      var permitted = [nameConstraints([[4, [{name: 'organizationName',
        value: 'Caf\u00e9', valueTagClass: ASN1.Type.UTF8}]]])];
      ASSERT.equal(verifyLeaf(permitted, org(ucs4('Caf\u00e9'), 28), []), true);
      ASSERT.equal(verifyLeaf(permitted,
        org('Caf\u00e9', ASN1.Type.BMPSTRING), []), true);
      ASSERT.equal(verifyLeaf(permitted,
        org('CAF\u00e9', ASN1.Type.UTF8), []), true);
    });

    it('should fail closed on URIs that URL parsers read differently',
      function() {
        // see GHSA-fx9c-v7fv-x2gr
        function uri(value) {
          return [san([{type: 6, value: value}])];
        }
        var permitted = [nameConstraints([[6, 'good.com']])];
        var excluded = [nameConstraints([], [[6, 'evil.com']])];
        var values = ['http://evil.com\\@good.com/', 'http://ev%69l.com/',
          'http://ev\til.com/', 'http://evil.com\\'];
        for(var i = 0; i < values.length; ++i) {
          ASSERT.equal(getError(function() {
            verifyLeaf(excluded, dn('leaf'), uri(values[i]));
          }).error, PKI.certificateError.unsupported_certificate);
        }
        ASSERT.equal(getError(function() {
          verifyLeaf(permitted, dn('leaf'), uri(values[0]));
        }).error, PKI.certificateError.unsupported_certificate);
        ASSERT.equal(
          verifyLeaf(permitted, dn('leaf'), uri('http://good.com/')), true);
        ASSERT.equal(verifyLeaf(permitted, dn('leaf'),
          uri('https://us%40er@GOOD.com:8443/a\\b')), true);
      });

    it('should check rfc822Name subtrees for a host', function() {
      ASSERT.equal(verifyLeaf([nameConstraints([[1, '@example.com']])],
        dn('leaf'), [san([{type: 1, value: 'u@example.com'}])]), true);
      ASSERT.equal(getError(function() {
        verifyLeaf([nameConstraints([], [[1, '@evil.com']])],
          dn('leaf'), [san([{type: 1, value: 'u@EVIL.com'}])]);
      }).nameValue, 'u@EVIL.com');
    });

    describe('SmtpUTF8Mailbox otherNames', function() {
      var SMTP_UTF8 = '1.3.6.1.5.5.7.8.9';

      // subjectAltName with one otherName, as ASN.1 since 'altNames' can't be
      // used to create otherNames
      function otherNameSan(children) {
        return {
          id: '2.5.29.17',
          value: ASN1.create(ASN1.Class.UNIVERSAL, ASN1.Type.SEQUENCE, true, [
            ASN1.create(ASN1.Class.CONTEXT_SPECIFIC, 0, true, children)])
        };
      }

      // value is encoded as UTF-8 by default
      function otherName(value, options) {
        options = options || {};
        return otherNameSan([
          ASN1.create(ASN1.Class.UNIVERSAL, ASN1.Type.OID, false,
            options.oidBytes ||
            ASN1.oidToDer(options.oid || SMTP_UTF8).getBytes()),
          ASN1.create(ASN1.Class.CONTEXT_SPECIFIC, 0, true, [
            ASN1.create(ASN1.Class.UNIVERSAL, options.type || ASN1.Type.UTF8,
              false, options.raw ? value : UTIL.encodeUtf8(value))
          ])
        ]);
      }

      var permitted = [nameConstraints([[1, 'good.example']])];
      var excluded = [nameConstraints([], [[1, 'evil.example']])];

      function check(constraints, value, options) {
        return verifyLeaf(constraints, dn('leaf'),
          [otherName(value, options)]);
      }

      it('should accept mailboxes within rfc822Name subtrees', function() {
        ASSERT.equal(check(permitted, 'jos\u00e9@good.example'), true);
        ASSERT.equal(check(permitted, 'jos\u00e9@GOOD.example'), true);
        ASSERT.equal(check(excluded, 'jos\u00e9@good.example'), true);
        ASSERT.equal(check([nameConstraints([[1, '.good.example']])],
          '\u533b\u751f@mail.good.example'), true);
        ASSERT.equal(check([nameConstraints([[1, 'xn--fa-hia.example']])],
          'jos\u00e9@xn--fa-hia.example'), true);
      });

      it('should reject mailboxes outside permitted subtrees', function() {
        var err = getError(function() {
          check(permitted, 'jos\u00e9@evil.example');
        });
        ASSERT.equal(err.error, PKI.certificateError.bad_certificate);
        ASSERT.equal(err.message,
          'Certificate subject name is not permitted by a name constraint.');
        ASSERT.equal(err.nameType, 'rfc822Name');
        ASSERT.equal(err.nameValue, 'jos\u00e9@evil.example');
      });

      it('should reject mailboxes within excluded subtrees', function() {
        var values = ['jos\u00e9@evil.example', 'jos\u00e9@EVIL.example',
          'jos\u00e9@evil.example.', 'a@evil.example', '"@"@evil.example'];
        values.forEach(function(value) {
          var err = getError(function() {
            check(excluded, value);
          });
          ASSERT.equal(err.error, PKI.certificateError.bad_certificate);
          ASSERT.equal(err.message,
            'Certificate subject name is excluded by a name constraint.');
          ASSERT.equal(err.nameValue, value);
        });
        // mailbox constraint
        ASSERT.equal(getError(function() {
          check([nameConstraints([], [[1, 'a@evil.example']])],
            'a@evil.example');
        }).error, PKI.certificateError.bad_certificate);
        // OID with a padded last arc, which derToOid() reads the same
        ASSERT.equal(getError(function() {
          check(excluded, 'a@evil.example', {
            oidBytes: '\x2b\x06\x01\x05\x05\x07\x08\x80\x09'
          });
        }).error, PKI.certificateError.bad_certificate);
      });

      it('should fail closed on mailboxes that cannot be checked', function() {
        var cases = [
          // no mailbox
          ['evil.example'],
          // non-ASCII domain
          ['a@\u00e9vil.example'],
          // invalid UTF-8
          ['jos\xe9@good.example', {raw: true}],
          // wrong string type
          ['a@good.example', {type: ASN1.Type.IA5STRING}]
        ];
        cases.forEach(function(args) {
          [permitted, excluded].forEach(function(constraints) {
            var err = getError(function() {
              check(constraints, args[0], args[1]);
            });
            ASSERT.equal(err.error,
              PKI.certificateError.unsupported_certificate);
            ASSERT.equal(err.nameType, 'rfc822Name');
          });
          // but not without rfc822Name subtrees
          ASSERT.equal(check([nameConstraints([], [[2, 'evil.example']])],
            args[0], args[1]), true);
          ASSERT.equal(check([], args[0], args[1]), true);
        });
      });

      it('should not check other otherNames as rfc822Names', function() {
        // userPrincipalName
        ASSERT.equal(check(permitted, 'a@evil.example',
          {oid: '1.3.6.1.4.1.311.20.2.3'}), true);
        // otherName without a type
        ASSERT.equal(verifyLeaf(permitted, dn('leaf'),
          [otherNameSan([])]), true);
      });
    });

    it('should fail closed on names that cannot be checked', function() {
      var err = getError(function() {
        verifyLeaf([nameConstraints([], [[1, '.evil.com']])],
          dn('leaf'), [san([{type: 1, value: 'a.evil.com'}])]);
      });
      ASSERT.equal(err.error, PKI.certificateError.unsupported_certificate);
      ASSERT.equal(err.nameType, 'rfc822Name');
      err = getError(function() {
        verifyLeaf([nameConstraints([], [[6, '.evil.com']])],
          dn('leaf'), [san([{type: 6, value: 'urn:uuid:1234'}])]);
      });
      ASSERT.equal(err.error, PKI.certificateError.unsupported_certificate);
      ASSERT.equal(err.nameType, 'uniformResourceIdentifier');
      // but not when there are no subtrees of the name's type
      ASSERT.equal(verifyLeaf([nameConstraints([], [[2, '.evil.com']])],
        dn('leaf'), [san([{type: 6, value: 'urn:uuid:1234'}])]), true);
    });

    it('should compare host names without a trailing dot', function() {
      // see GHSA-g43v-85q5-vxpx and PoC in /tests/pocs/
      function excluded(subtrees, leafSubject, altNames) {
        return getError(function() {
          verifyLeaf([nameConstraints([], subtrees)], leafSubject,
            altNames ? [san(altNames)] : []);
        });
      }
      var message =
        'Certificate subject name is excluded by a name constraint.';
      ASSERT.equal(excluded([[2, 'evil.com']], dn('leaf'),
        [{type: 2, value: 'evil.com.'}]).message, message);
      ASSERT.equal(excluded([[2, 'evil.com']], dn('leaf'),
        [{type: 2, value: 'www.evil.com.'}]).message, message);
      ASSERT.equal(excluded([[1, 'evil.com']], dn('leaf'),
        [{type: 1, value: 'a@evil.com.'}]).message, message);
      ASSERT.equal(excluded([[6, '.evil.com']], dn('leaf'),
        [{type: 6, value: 'https://www.evil.com./'}]).message, message);
      // a commonName checked as a dNSName (no dNSName subjectAltName)
      ASSERT.equal(excluded([[2, 'evil.com']], dn('evil.com.'), null).message,
        message);
      // a base with a trailing dot
      ASSERT.equal(excluded([[2, 'evil.com.']], dn('leaf'),
        [{type: 2, value: 'evil.com'}]).message, message);
      // valid names are still accepted
      ASSERT.equal(verifyLeaf([nameConstraints([[2, 'example.com']])],
        dn('leaf'), [san([{type: 2, value: 'www.example.com.'}])]), true);
      ASSERT.equal(verifyLeaf([nameConstraints([], [[2, 'evil.com']])],
        dn('leaf'), [san([{type: 2, value: 'good.com.'}])]), true);
    });

    it('should fail closed on host names with extra dots', function() {
      // see GHSA-g43v-85q5-vxpx and PoC in /tests/pocs/
      var err = getError(function() {
        verifyLeaf([nameConstraints([], [[2, 'evil.com']])],
          dn('leaf'), [san([{type: 2, value: 'evil.com..'}])]);
      });
      ASSERT.equal(err.error, PKI.certificateError.unsupported_certificate);
      ASSERT.equal(err.nameType, 'dNSName');
      // a base of '.' would otherwise permit any name
      err = getError(function() {
        verifyLeaf([nameConstraints([[2, '.']])],
          dn('leaf'), [san([{type: 2, value: 'www.example.com'}])]);
      });
      ASSERT.equal(err.error, PKI.certificateError.unsupported_certificate);
    });

    it('should check wildcard dNSNames against excluded subtrees', function() {
      // see GHSA-v534-89xw-5wvm and PoC in /tests/pocs/
      var exclude = [nameConstraints([], [[2, 'bank.example.com']])];
      function dnsName(value) {
        return [san([{type: 2, value: value}])];
      }
      function excluded(leafSubject, leafExtensions) {
        return getError(function() {
          verifyLeaf(exclude, leafSubject, leafExtensions);
        }).message;
      }
      var message =
        'Certificate subject name is excluded by a name constraint.';
      ASSERT.equal(excluded(dn('leaf'), dnsName('*.example.com')), message);
      ASSERT.equal(excluded(dn('leaf'), dnsName('ba*.example.com')), message);
      ASSERT.equal(excluded(dn('leaf'), dnsName('*.bank.example.com')),
        message);
      // a wildcard commonName checked as a dNSName
      ASSERT.equal(excluded(dn('*.example.com'), []), message);
      // wildcards that can't match the excluded name
      ASSERT.equal(verifyLeaf(exclude, dn('leaf'), dnsName('*.other.com')),
        true);
      ASSERT.equal(verifyLeaf(exclude, dn('leaf'),
        dnsName('*.www.example.com')), true);
      ASSERT.equal(verifyLeaf(exclude, dn('leaf'), dnsName('www.example.com')),
        true);
      // permitted subtrees compare wildcards as written
      var permit = [nameConstraints([[2, 'example.com']])];
      ASSERT.equal(verifyLeaf(permit, dn('leaf'), dnsName('*.example.com')),
        true);
      ASSERT.equal(verifyLeaf(permit, dn('*.example.com'), []), true);
      ASSERT.equal(getError(function() {
        verifyLeaf([nameConstraints([[2, 'bank.example.com']])], dn('leaf'),
          dnsName('*.example.com'));
      }).message, 'Certificate subject name is not permitted by a name ' +
        'constraint.');
    });

    it('should only scan long host names once', function() {
      // see GHSA-54mv-5qqw-jjmg and PoC in /tests/pocs/
      function _repeat(str, count) {
        return new Array(count + 1).join(str);
      }

      // counts the characters that indexOf() may scan during verification
      function _countScanned(cn, excluded) {
        var ca = issue({
          subject: dn('CA'), issuer: rootDn, ca: true,
          extensions: [nameConstraints([], excluded)]
        });
        var leaf = issue({subject: dn(cn), issuer: dn('CA')});
        var scanned = 0;
        var indexOf = String.prototype.indexOf;
        String.prototype.indexOf = function() {
          scanned += this.length;
          return indexOf.apply(this, arguments);
        };
        try {
          ASSERT.equal(
            PKI.verifyCertificateChain(caStore, [leaf, ca]), true);
        } finally {
          String.prototype.indexOf = indexOf;
        }
        return scanned;
      }

      var length = 10000;
      var excluded = [];
      for(var i = 0; i < 500; ++i) {
        excluded.push([2, 'x']);
      }
      [
        // many wildcard characters
        {cn: _repeat('*', length) + '.example.com', excluded: [[2, 'x']]},
        // many subtrees, without and with a wildcard
        {cn: _repeat('a', length) + '.example.com', excluded: excluded},
        {cn: '*.' + _repeat('a', length) + '.com', excluded: excluded}
      ].forEach(function(test) {
        // more than 5000000 if names are scanned for each character or subtree
        var scanned = _countScanned(test.cn, test.excluded);
        ASSERT.ok(scanned < 20 * length, 'scanned ' + scanned);
      });
    });

    describe('directoryNames with multi-valued RDNs', function() {
      // see GHSA-cr65-7wx4-q5vw
      // creates a name from an array of RDNs, that are arrays of
      // [short name, value]
      function _name(rdns) {
        return ASN1.create(ASN1.Class.UNIVERSAL, ASN1.Type.SEQUENCE, true,
          rdns.map(function(rdn) {
            return ASN1.create(ASN1.Class.UNIVERSAL, ASN1.Type.SET, true,
              rdn.map(function(attr) {
                var name = PKI.distinguishedNameToAsn1(
                  {attributes: [{type: PKI.oids[
                    {O: 'organizationName', OU: 'organizationalUnitName',
                      CN: 'commonName'}[attr[0]]], value: attr[1]}]});
                return name.value[0].value[0];
              }));
          }));
      }

      var subtree = function(tag, rdns) {
        return ASN1.create(ASN1.Class.CONTEXT_SPECIFIC, tag, true, [
          ASN1.create(ASN1.Class.UNIVERSAL, ASN1.Type.SEQUENCE, true, [
            ASN1.create(
              ASN1.Class.CONTEXT_SPECIFIC, 4, true, [_name(rdns)])
          ])
        ]);
      };

      // verifies a certificate with a subject under a CA with one subtree
      function _verify(tag, base, subject) {
        var ca = issue({
          subject: dn('CA'), issuer: rootDn, ca: true, extensions: [{
            id: '2.5.29.30',
            value: ASN1.create(ASN1.Class.UNIVERSAL, ASN1.Type.SEQUENCE, true,
              [subtree(tag, base)])
          }]
        });
        var leaf = PKI.certificateToAsn1(
          issue({subject: dn('leaf'), issuer: dn('CA')}));
        // change the subject and sign again
        var tbs = leaf.value[0];
        tbs.value[5] = _name(subject);
        var md = MD.sha256.create();
        md.update(ASN1.toDer(tbs).getBytes());
        leaf.value[2].value = '\x00' + keys.privateKey.sign(md);
        leaf = PKI.certificateFromAsn1(
          ASN1.fromDer(ASN1.toDer(leaf).getBytes()));
        try {
          return PKI.verifyCertificateChain(caStore, [leaf, ca]);
        } catch(e) {
          ASSERT.equal(e.nameType, 'directoryName');
          if(e.error === PKI.certificateError.unsupported_certificate) {
            return null;
          }
          ASSERT.equal(e.error, PKI.certificateError.bad_certificate);
          return false;
        }
      }

      var O = ['O', 'Good'];
      var OU = ['OU', 'Sales'];
      var CN = ['CN', 'leaf'];

      it('should check permitted subtrees', function() {
        // same RDNs, in any order and with any case
        ASSERT.equal(_verify(0, [[O]], [[O], [CN]]), true);
        ASSERT.equal(_verify(0, [[O], [OU]], [[O], [OU], [CN]]), true);
        ASSERT.equal(_verify(0, [[O, OU]], [[O, OU], [CN]]), true);
        ASSERT.equal(_verify(0, [[O, OU]], [[OU, O], [CN]]), true);
        ASSERT.equal(
          _verify(0, [[O, OU]], [[['OU', 'SALES'], O], [CN]]), true);
        // other attributes in an RDN
        ASSERT.equal(_verify(0, [[O]], [[O, OU], [CN]]), false);
        ASSERT.equal(_verify(0, [[O, OU]], [[O, O], [CN]]), false);
        ASSERT.equal(_verify(0, [[O, O]], [[O, OU], [CN]]), false);
        ASSERT.equal(_verify(0, [[O, OU]], [[O, ['OU', 'x']]]), false);
        // other RDN boundaries
        ASSERT.equal(_verify(0, [[O], [OU]], [[O, OU], [CN]]), false);
        ASSERT.equal(_verify(0, [[O, OU]], [[O], [OU], [CN]]), false);
      });

      it('should check excluded subtrees', function() {
        ASSERT.equal(_verify(1, [[O]], [[O], [CN]]), false);
        ASSERT.equal(_verify(1, [[O, OU]], [[O, OU], [CN]]), false);
        // in any order
        ASSERT.equal(_verify(1, [[O, OU]], [[OU, O], [CN]]), false);
        // with more attributes
        ASSERT.equal(_verify(1, [[O]], [[O, OU], [CN]]), false);
        ASSERT.equal(_verify(1, [[O]], [[OU, O], [CN]]), false);
        // others
        ASSERT.equal(_verify(1, [[O, OU]], [[O], [CN]]), true);
        ASSERT.equal(_verify(1, [[O]], [[['O', 'x']], [CN]]), true);
        ASSERT.equal(_verify(1, [[O]], [[OU], [O], [CN]]), true);
      });

      it('should fail closed on RDNs without attributes', function() {
        [
          [[], [O], [CN]], [[], [], [O], [CN]], [[O], [], [CN]], [[O], [CN], []]
        ].forEach(function(subject) {
          ASSERT.equal(_verify(1, [[O]], subject), null);
          ASSERT.equal(_verify(0, [[O]], subject), null);
        });
        // in a constraint
        ASSERT.equal(_verify(1, [[], [O]], [[O], [CN]]), null);
        ASSERT.equal(_verify(0, [[O], []], [[O], [CN]]), null);
      });

      it('should not change parsed attributes', function() {
        var attributes = PKI.RDNAttributesAsArray(_name([[O, OU], [CN]]));
        ASSERT.deepEqual(Object.keys(attributes), ['0', '1', '2']);
        ASSERT.deepEqual(attributes.map(function(attr) {
          return attr.shortName + '=' + attr.value;
        }), ['O=Good', 'OU=Sales', 'CN=leaf']);
      });
    });

    it('should check every subjectAltName extension', function() {
      var ca = issue({
        subject: dn('CA'), issuer: rootDn, ca: true, raw: true,
        extensions: [nameConstraints([[2, '.example.com']])]
      });
      var leaf = issue({subject: dn('leaf'), issuer: dn('CA'), raw: true,
        extensions: [san([{type: 2, value: 'www.example.com'}]),
          san([{type: 2, value: 'evil.com'}])]});
      ASSERT.equal(getError(function() {
        PKI.verifyCertificateChain(caStore, [leaf, ca]);
      }).nameValue, 'evil.com');
    });

    it('should check names in the deprecated subjectAltName extension',
      function() {
        // see GHSA-3749-gxg9-4qm7 and PoC in /tests/pocs/
        function oldSan(altNames) {
          return {id: '2.5.29.7', altNames: altNames};
        }
        var permitted = [nameConstraints([[2, '.example.com']])];
        // 2.5.29.7 before 2.5.29.17: getExtension() returns 2.5.29.17, but
        // all names are checked
        var leaf = issue({subject: dn('leaf'), issuer: dn('CA'),
          extensions: [oldSan([{type: 2, value: 'evil.com'}]),
            san([{type: 2, value: 'www.example.com'}])]});
        ASSERT.equal(
          leaf.getExtension('subjectAltName').altNames[0].value,
          'www.example.com');
        ASSERT.equal(getError(function() {
          verifyLeaf(permitted, dn('leaf'), leaf.extensions);
        }).nameValue, 'evil.com');
        // only 2.5.29.7, with a host name common name
        ASSERT.equal(getError(function() {
          verifyLeaf(permitted, dn('www.example.com'),
            [oldSan([{type: 2, value: 'evil.com'}])]);
        }).nameValue, 'evil.com');
        // excluded name only in 2.5.29.7
        ASSERT.equal(getError(function() {
          verifyLeaf([nameConstraints([], [[2, 'evil.com']])], dn('leaf'),
            [oldSan([{type: 2, value: 'evil.com'}])]);
        }).nameValue, 'evil.com');
        // a dNSName in 2.5.29.7 doesn't stop the common name check
        ASSERT.equal(getError(function() {
          verifyLeaf(permitted, dn('evil.com'),
            [oldSan([{type: 2, value: 'www.example.com'}])]);
        }).nameValue, 'evil.com');
        ASSERT.equal(verifyLeaf(permitted, dn('leaf'),
          [oldSan([{type: 2, value: 'www.example.com'}])]), true);
      });

    it('should parse an invalid nameConstraints extension', function() {
      var ext = {id: '2.5.29.30', value: ASN1.create(
        ASN1.Class.UNIVERSAL, ASN1.Type.OCTETSTRING, false, 'junk')};
      var ca = issue({
        subject: dn('CA'), issuer: rootDn, ca: true, extensions: [ext]
      });
      ASSERT.equal(ca.getExtension('nameConstraints').permittedSubtrees,
        undefined);
      var leaf = issue({subject: dn('leaf'), issuer: dn('CA')});
      var err = getError(function() {
        PKI.verifyCertificateChain(caStore, [leaf, ca]);
      });
      ASSERT.equal(err.error, PKI.certificateError.unsupported_certificate);
      ASSERT.equal(err.message,
        'Certificate name constraint could not be parsed.');
    });

    it('should limit the work done to check directory names', function() {
      // each attribute of a subtree counts, not only the subtree
      function name(length, last) {
        var rval = [];
        for(var i = 1; i < length; ++i) {
          rval.push({name: 'organizationName', value: 'a'});
        }
        rval.push({name: 'commonName', value: last});
        return rval;
      }
      function verify(names, subtrees, length) {
        var i;
        var altNames = [];
        for(i = 0; i < names; ++i) {
          altNames.push(generalName(4, name(length, 'n' + i)));
        }
        var excluded = [];
        for(i = 0; i < subtrees; ++i) {
          excluded.push([4, name(length, 's' + i)]);
        }
        return verifyLeaf([nameConstraints([], excluded)], dn('leaf'), [{
          id: '2.5.29.17',
          value: ASN1.create(
            ASN1.Class.UNIVERSAL, ASN1.Type.SEQUENCE, true, altNames)
        }]);
      }
      ASSERT.equal(verify(20, 20, 100), true);
      ASSERT.equal(verify(1, 1000, 5), true);
      var err = getError(function() {
        verify(100, 100, 110);
      });
      ASSERT.equal(err.error, PKI.certificateError.unsupported_certificate);
      ASSERT.equal(err.message,
        'Certificate name constraints require too many checks.');
    });

    it('should limit the work done to check name constraints', function() {
      // like OpenSSL, at most 2^20 name and subtree comparisons
      function names(n, type, prefix) {
        var rval = [];
        for(var i = 0; i < n; ++i) {
          rval.push(type === 'san' ?
            {type: 2, value: prefix + i + '.example.com'} :
            [2, prefix + i + '.evil.com']);
        }
        return rval;
      }
      var err = getError(function() {
        verifyLeaf([nameConstraints([], names(1024, 'nc', 'x'))],
          dn('leaf'), [san(names(1024, 'san', 'n'))]);
      });
      ASSERT.equal(err.error, PKI.certificateError.unsupported_certificate);
      ASSERT.equal(err.message,
        'Certificate name constraints require too many checks.');
      ASSERT.equal(verifyLeaf([nameConstraints([], names(500, 'nc', 'x'))],
        dn('leaf'), [san(names(500, 'san', 'n'))]), true);
    });

    it('should verify chains without nameConstraints as before', function() {
      ASSERT.equal(verifyLeaf([], dn('anything', 'Any'),
        [san([{type: 2, value: 'evil.com'}, {type: 7, ip: '192.168.1.1'},
          {type: 1, value: 'a@b.c'}])]), true);
    });
  });

  // TODO: add sha-512 and sha-256 fingerprint tests

  describe('public key fingerprints', function() {
    it('should get a SHA-1 RSAPublicKey fingerprint', function() {
      var publicKey = PKI.publicKeyFromPem(_pem.publicKey);
      var fp = PKI.getPublicKeyFingerprint(publicKey, {type: 'RSAPublicKey'});
      ASSERT.equal(fp.toHex(), 'f57563e0c75d6e9b03fafdb2fd72349f23030300');
    });

    it('should get a SHA-1 SubjectPublicKeyInfo fingerprint', function() {
      var publicKey = PKI.publicKeyFromPem(_pem.publicKey);
      var fp = PKI.getPublicKeyFingerprint(
        publicKey, {type: 'SubjectPublicKeyInfo'});
      ASSERT.equal(fp.toHex(), '984724bc548bbc2c8acbac044bd8d518abd26dd8');
    });

    it('should get a hex SHA-1 RSAPublicKey fingerprint', function() {
      var publicKey = PKI.publicKeyFromPem(_pem.publicKey);
      var fp = PKI.getPublicKeyFingerprint(
        publicKey, {type: 'RSAPublicKey', encoding: 'hex'});
      ASSERT.equal(fp, 'f57563e0c75d6e9b03fafdb2fd72349f23030300');
    });

    it('should get a hex, colon-delimited SHA-1 RSAPublicKey fingerprint', function() {
      var publicKey = PKI.publicKeyFromPem(_pem.publicKey);
      var fp = PKI.getPublicKeyFingerprint(
        publicKey, {type: 'RSAPublicKey', encoding: 'hex', delimiter: ':'});
      ASSERT.equal(
        fp, 'f5:75:63:e0:c7:5d:6e:9b:03:fa:fd:b2:fd:72:34:9f:23:03:03:00');
    });

    it('should get a hex, colon-delimited SHA-1 SubjectPublicKeyInfo fingerprint', function() {
      var publicKey = PKI.publicKeyFromPem(_pem.publicKey);
      var fp = PKI.getPublicKeyFingerprint(
        publicKey, {
          type: 'SubjectPublicKeyInfo',
          encoding: 'hex',
          delimiter: ':'
        });
      ASSERT.equal(
        fp, '98:47:24:bc:54:8b:bc:2c:8a:cb:ac:04:4b:d8:d5:18:ab:d2:6d:d8');
    });

    it('should get an MD5 RSAPublicKey fingerprint', function() {
      var publicKey = PKI.publicKeyFromPem(_pem.publicKey);
      var fp = PKI.getPublicKeyFingerprint(
        publicKey, {md: MD.md5.create(), type: 'RSAPublicKey'});
      ASSERT.equal(fp.toHex(), 'c7da180cc48d31a071d31a78bc43d9d7');
    });

    it('should get an MD5 SubjectPublicKeyInfo fingerprint', function() {
      var publicKey = PKI.publicKeyFromPem(_pem.publicKey);
      var fp = PKI.getPublicKeyFingerprint(
        publicKey, {md: MD.md5.create(), type: 'SubjectPublicKeyInfo'});
      ASSERT.equal(fp.toHex(), 'e5c5ba577fe24fb8a678d8d58f539cd7');
    });

    it('should get a hex MD5 RSAPublicKey fingerprint', function() {
      var publicKey = PKI.publicKeyFromPem(_pem.publicKey);
      var fp = PKI.getPublicKeyFingerprint(
        publicKey,
        {md: MD.md5.create(), type: 'RSAPublicKey', encoding: 'hex'});
      ASSERT.equal(fp, 'c7da180cc48d31a071d31a78bc43d9d7');
    });

    it('should get a hex, colon-delimited MD5 RSAPublicKey fingerprint', function() {
      var publicKey = PKI.publicKeyFromPem(_pem.publicKey);
      var fp = PKI.getPublicKeyFingerprint(
        publicKey, {
          md: MD.md5.create(),
          type: 'RSAPublicKey',
          encoding: 'hex',
          delimiter: ':'
        });
      ASSERT.equal(fp, 'c7:da:18:0c:c4:8d:31:a0:71:d3:1a:78:bc:43:d9:d7');
    });

    it('should get a hex, colon-delimited MD5 SubjectPublicKeyInfo fingerprint', function() {
      var publicKey = PKI.publicKeyFromPem(_pem.publicKey);
      var fp = PKI.getPublicKeyFingerprint(
        publicKey, {
          md: MD.md5.create(),
          type: 'SubjectPublicKeyInfo',
          encoding: 'hex',
          delimiter: ':'
        });
      ASSERT.equal(fp, 'e5:c5:ba:57:7f:e2:4f:b8:a6:78:d8:d5:8f:53:9c:d7');
    });
  });

  describe('signature checks of a chain', function() {
    // number of signature checks
    var checks;

    beforeEach(function() {
      checks = 0;
    });

    // creates a certificate with a key of the given sizes in bits; signatures
    // are not computed but only counted, and are valid unless noted
    function issue(subject, issuer, nBits, eBits, invalid) {
      var ONE = JSBN.BigInteger.ONE;
      var cert = PKI.createCertificate();
      cert.publicKey = PKI.setRsaPublicKey(
        ONE.shiftLeft(nBits - 1).add(ONE), ONE.shiftLeft(eBits - 1).add(ONE));
      cert.validity.notBefore = new Date(2020, 0, 1);
      cert.validity.notAfter = new Date(2030, 0, 1);
      cert.setSubject([{name: 'commonName', value: subject}]);
      cert.setIssuer([{name: 'commonName', value: issuer}]);
      cert.setExtensions([{name: 'basicConstraints', cA: true}]);
      cert.signatureOid = cert.siginfo.algorithmOid =
        PKI.oids.sha256WithRSAEncryption;
      cert.signature = 'signature';
      cert.verify = function() {
        ++checks;
        return !invalid;
      };
      return cert;
    }

    // creates a chain that ends in a self-signed certificate
    function createChain(length, nBits, eBits) {
      var chain = [];
      for(var i = 0; i < length; ++i) {
        chain.push(issue(
          'c' + i, 'c' + Math.min(i + 1, length - 1), nBits, eBits));
      }
      return chain;
    }

    function verify(store, chain, callback) {
      return PKI.verifyCertificateChain(PKI.createCaStore(store), chain, {
        validityCheckDate: new Date(2025, 0, 1),
        verify: callback
      });
    }

    function isTooMuchWork(err) {
      return err.error === PKI.certificateError.unsupported_certificate &&
        /signatures require too much work/.test(err.message);
    }

    it('should limit the work for untrusted chains', function() {
      // [length, modulus bits, exponent bits, most checks]
      [
        [47, 3072, 3071, 1],
        [47, 2048, 2047, 4],
        [47, 16384, 64, 2],
        [47, 16384, 17, 7],
        [1000, 2048, 17, 481]
      ].forEach(function(args) {
        checks = 0;
        ASSERT.throws(function() {
          verify([], createChain(args[0], args[1], args[2]));
        }, isTooMuchWork);
        ASSERT.equal(checks, args[3]);
      });
    });

    it('should not do more work if a callback ignores errors', function() {
      var errors = 0;
      ASSERT.equal(verify([], createChain(47, 3072, 3071), function(verified) {
        errors += (verified === true) ? 0 : 1;
        return true;
      }), true);
      ASSERT.equal(checks, 1);
      ASSERT.equal(errors, 46);
    });

    it('should accept long chains with common keys', function() {
      [[100, 2048, 17], [100, 4096, 17], [20, 8192, 17], [5, 16384, 17],
        [4, 2048, 2047], [1, 3072, 3071]].forEach(function(args) {
        checks = 0;
        var chain = createChain(args[0], args[1], args[2]);
        ASSERT.equal(verify([chain[chain.length - 1]], chain), true);
        ASSERT.ok(checks >= args[0] - 1);
      });
    });

    it('should not count keys from the CA store', function() {
      var store = [];
      for(var i = 0; i < 9; ++i) {
        store.push(issue('root', 'root', 3072, 3071, i < 8));
        store[i].serialNumber = '0' + (i + 1);
      }
      ASSERT.equal(
        verify(store, [issue('leaf', 'root', 2048, 17)]), true);
      ASSERT.equal(checks, 9);
    });
  });

  describe('CA store', function() {
    it('should add a certificate object to a store', function() {
      var cert = PKI.certificateFromPem(_pem.certificate);
      var caStore = PKI.createCaStore();
      caStore.addCertificate(cert);
      ASSERT.ok(caStore.hasCertificate(cert));
      ASSERT.equal(caStore.listAllCertificates().length, 1);
    });

    it('should add a PEM certificate to a store', function() {
      var caStore = PKI.createCaStore();
      caStore.addCertificate(_pem.certificate);
      ASSERT.ok(caStore.hasCertificate(_pem.certificate));
      ASSERT.equal(caStore.listAllCertificates().length, 1);
    });

    it('should add two certificate objects to a store', function() {
      var cert1 = PKI.certificateFromPem(_pem.certificate);
      var cert2 = PKI.certificateFromPem(_pem_sha256.certificate);
      var caStore = PKI.createCaStore();
      caStore.addCertificate(cert1);
      caStore.addCertificate(cert2);
      ASSERT.ok(caStore.hasCertificate(cert1));
      ASSERT.ok(caStore.hasCertificate(cert2));
      ASSERT.equal(caStore.listAllCertificates().length, 2);
    });

    it('should add two PEM certificates to a store', function() {
      var cert1 = _pem.certificate;
      var cert2 = _pem_sha256.certificate;
      var caStore = PKI.createCaStore();
      caStore.addCertificate(cert1);
      caStore.addCertificate(cert2);
      ASSERT.ok(caStore.hasCertificate(cert1));
      ASSERT.ok(caStore.hasCertificate(cert2));
      ASSERT.equal(caStore.listAllCertificates().length, 2);
    });

    it('should remove a certificate object from a store', function() {
      var cert1 = PKI.certificateFromPem(_pem.certificate);
      var cert2 = PKI.certificateFromPem(_pem_sha256.certificate);
      var caStore = PKI.createCaStore();
      caStore.addCertificate(cert1);
      caStore.addCertificate(cert2);
      var result = caStore.removeCertificate(cert1);
      ASSERT.equal(PKI.certificateToPem(result), PKI.certificateToPem(cert1));
      ASSERT.ok(!caStore.hasCertificate(cert1));
      ASSERT.ok(caStore.hasCertificate(cert2));
      ASSERT.equal(caStore.listAllCertificates().length, 1);
    });

    it('should remove a PEM certificate from a store', function() {
      var cert1 = _pem.certificate;
      var cert2 = _pem_sha256.certificate;
      var caStore = PKI.createCaStore();
      caStore.addCertificate(cert1);
      caStore.addCertificate(cert2);
      var result = caStore.removeCertificate(cert1);
      ASSERT.equal(PKI.certificateToPem(result), cert1);
      ASSERT.ok(!caStore.hasCertificate(cert1));
      ASSERT.ok(caStore.hasCertificate(cert2));
      ASSERT.equal(caStore.listAllCertificates().length, 1);
    });

    it('should remove a certificate object from a store with two remaining', function() {
      var cert1 = PKI.certificateFromPem(_pem.certificate);
      var cert2 = PKI.certificateFromPem(_pem_sha256.certificate);
      var cert3 = PKI.certificateFromPem(_pem_sha512.certificate);
      var caStore = PKI.createCaStore();
      caStore.addCertificate(cert1);
      caStore.addCertificate(cert2);
      caStore.addCertificate(cert3);
      var result = caStore.removeCertificate(cert1);
      ASSERT.equal(PKI.certificateToPem(result), PKI.certificateToPem(cert1));
      ASSERT.ok(!caStore.hasCertificate(cert1));
      ASSERT.ok(caStore.hasCertificate(cert2));
      ASSERT.ok(caStore.hasCertificate(cert3));
      ASSERT.equal(caStore.listAllCertificates().length, 2);
    });

    it('should remove a PEM certificate from a store with two remaining', function() {
      var cert1 = _pem.certificate;
      var cert2 = _pem_sha256.certificate;
      var cert3 = _pem_sha512.certificate;
      var caStore = PKI.createCaStore();
      caStore.addCertificate(cert1);
      caStore.addCertificate(cert2);
      caStore.addCertificate(cert3);
      var result = caStore.removeCertificate(cert1);
      ASSERT.equal(PKI.certificateToPem(result), cert1);
      ASSERT.ok(!caStore.hasCertificate(cert1));
      ASSERT.ok(caStore.hasCertificate(cert2));
      ASSERT.ok(caStore.hasCertificate(cert3));
      ASSERT.equal(caStore.listAllCertificates().length, 2);
    });

    it('should add two certificate objects with the same subject to a store', function() {
      var cert1 = PKI.certificateFromPem(_pem_same_subject[0]);
      var cert2 = PKI.certificateFromPem(_pem_same_subject[1]);
      var caStore = PKI.createCaStore();
      caStore.addCertificate(cert1);
      caStore.addCertificate(cert2);
      ASSERT.ok(caStore.hasCertificate(cert1));
      ASSERT.ok(caStore.hasCertificate(cert2));
      ASSERT.equal(caStore.listAllCertificates().length, 2);
    });

    it('should add two PEM certificates with the same subject to a store', function() {
      var cert1 = _pem_same_subject[0];
      var cert2 = _pem_same_subject[1];
      var caStore = PKI.createCaStore();
      caStore.addCertificate(cert1);
      caStore.addCertificate(cert2);
      ASSERT.ok(caStore.hasCertificate(cert1));
      ASSERT.ok(caStore.hasCertificate(cert2));
      ASSERT.equal(caStore.listAllCertificates().length, 2);
    });

    it('should remove a certificate object with the same subject from a store', function() {
      var cert1 = PKI.certificateFromPem(_pem_same_subject[0]);
      var cert2 = PKI.certificateFromPem(_pem_same_subject[1]);
      var caStore = PKI.createCaStore();
      caStore.addCertificate(cert1);
      caStore.addCertificate(cert2);
      caStore.removeCertificate(cert1);
      ASSERT.ok(!caStore.hasCertificate(cert1));
      ASSERT.ok(caStore.hasCertificate(cert2));
      ASSERT.equal(caStore.listAllCertificates().length, 1);
    });

    it('should remove a PEM certificate with the same subject from a store', function() {
      var cert1 = _pem_same_subject[0];
      var cert2 = _pem_same_subject[1];
      var caStore = PKI.createCaStore();
      caStore.addCertificate(cert1);
      caStore.addCertificate(cert2);
      caStore.removeCertificate(cert1);
      ASSERT.ok(!caStore.hasCertificate(cert1));
      ASSERT.ok(caStore.hasCertificate(cert2));
      ASSERT.equal(caStore.listAllCertificates().length, 1);
    });

    it('should remove a certificate object from a store with the same subject with two remaining', function() {
      var cert1 = PKI.certificateFromPem(_pem_same_subject[0]);
      var cert2 = PKI.certificateFromPem(_pem_same_subject[1]);
      var cert3 = PKI.certificateFromPem(_pem_sha512.certificate);
      var caStore = PKI.createCaStore();
      caStore.addCertificate(cert1);
      caStore.addCertificate(cert2);
      caStore.addCertificate(cert3);
      caStore.removeCertificate(cert1);
      ASSERT.ok(!caStore.hasCertificate(cert1));
      ASSERT.ok(caStore.hasCertificate(cert2));
      ASSERT.ok(caStore.hasCertificate(cert3));
      ASSERT.equal(caStore.listAllCertificates().length, 2);
    });

    it('should remove a PEM certificate from a store with the same subject with two remaining', function() {
      var cert1 = _pem_same_subject[0];
      var cert2 = _pem_same_subject[1];
      var cert3 = _pem_sha512.certificate;
      var caStore = PKI.createCaStore();
      caStore.addCertificate(cert1);
      caStore.addCertificate(cert2);
      caStore.addCertificate(cert3);
      caStore.removeCertificate(cert1);
      ASSERT.ok(!caStore.hasCertificate(cert1));
      ASSERT.ok(caStore.hasCertificate(cert2));
      ASSERT.ok(caStore.hasCertificate(cert3));
      ASSERT.equal(caStore.listAllCertificates().length, 2);
    });

    it('should fail to remove a PEM certificate from a store', function() {
      var cert1 = _pem.certificate;
      var cert2 = _pem_sha256.certificate;
      var cert3 = _pem_sha512.certificate;
      var caStore = PKI.createCaStore();
      caStore.addCertificate(cert1);
      caStore.addCertificate(cert2);
      caStore.addCertificate(cert3);
      var result = caStore.removeCertificate(cert1);
      ASSERT.equal(PKI.certificateToPem(result), cert1);
      result = caStore.removeCertificate(cert2);
      ASSERT.equal(PKI.certificateToPem(result), cert2);
      result = caStore.removeCertificate(cert3);
      ASSERT.equal(PKI.certificateToPem(result), cert3);
      result = caStore.removeCertificate(cert1);
      ASSERT.equal(result, null);
      result = caStore.removeCertificate(cert2);
      ASSERT.equal(result, null);
      result = caStore.removeCertificate(cert3);
      ASSERT.equal(result, null);
      ASSERT.equal(caStore.listAllCertificates().length, 0);
    });

    it('should keep same-subject certificates in a store after failed verification', function() {
      // see GHSA-4487-j8r4-4g2f and issue #1003
      var test = createSameSubjectCaStore();
      var caStore = test.caStore;

      // certificate that names the shared subject as its issuer but is
      // signed by a different key
      var keys = {
        privateKey: PKI.privateKeyFromPem(_pem_sha512.privateKey),
        publicKey: PKI.publicKeyFromPem(_pem_sha512.publicKey)
      };
      var cert = createCertificate({
        publicKey: keys.publicKey,
        signingKey: keys.privateKey,
        serialNumber: '05',
        subject: [{name: 'commonName', value: 'other'}],
        issuer: test.subject,
        isCA: false
      });

      ASSERT.throws(function() {
        PKI.verifyCertificateChain(caStore, [cert]);
      }, function(err) {
        return /^Certificate signature is invalid\.$/.test(err.message) &&
          err.error === 'forge.pki.BadCertificate';
      });
      ASSERT.ok(caStore.hasCertificate(test.caA));
      ASSERT.ok(caStore.hasCertificate(test.caB));
      ASSERT.equal(caStore.listAllCertificates().length, 2);

      // certificates issued by either CA still verify
      ASSERT.equal(PKI.verifyCertificateChain(caStore, [test.leafA]), true);
      ASSERT.equal(PKI.verifyCertificateChain(caStore, [test.leafB]), true);
    });

    it('should repeatedly verify chains with same-subject certificates in a store', function() {
      var test = createSameSubjectCaStore();
      var caStore = test.caStore;
      var leaves = [test.leafA, test.leafB, test.leafA, test.leafB, test.leafB];
      for(var i = 0; i < leaves.length; ++i) {
        ASSERT.equal(PKI.verifyCertificateChain(caStore, [leaves[i]]), true);
      }
      ASSERT.ok(caStore.hasCertificate(test.caA));
      ASSERT.ok(caStore.hasCertificate(test.caB));
      ASSERT.equal(caStore.listAllCertificates().length, 2);
    });
  });

  function findIndex(array, predicateObj) {
    var result = -1;
    array.forEach(function(el, index) {
      var match = Object.keys(predicateObj).reduce(function(soFar, key) {
        return soFar && el[key] === predicateObj[key];
      }, true);
      if(match) {
        result = index;
      }
    });
    return result;
  }

  // creates a root CA, the given CAs (each issued by the previous one, the
  // first by the root) and a leaf issued by the last CA, then verifies the
  // chain; each CA option is {pathLenConstraint: <number>, keyUsage: <bool>}
  // with both properties optional
  function verifyPathLenChain(cas) {
    var keys = {
      privateKey: PKI.privateKeyFromPem(_pem.privateKey),
      publicKey: PKI.publicKeyFromPem(_pem.publicKey)
    };
    var serialNumber = 0;
    function issue(subject, issuer, extensions) {
      var cert = PKI.createCertificate();
      cert.publicKey = keys.publicKey;
      cert.serialNumber = '0' + (++serialNumber);
      cert.validity.notBefore = new Date();
      cert.validity.notAfter = new Date();
      cert.validity.notAfter.setFullYear(
        cert.validity.notBefore.getFullYear() + 1);
      cert.setSubject([{name: 'commonName', value: subject}]);
      cert.setIssuer([{name: 'commonName', value: issuer}]);
      cert.setExtensions(extensions);
      cert.sign(keys.privateKey, MD.sha256.create());
      // round-trip so that the parsed extensions are verified
      return PKI.certificateFromPem(PKI.certificateToPem(cert));
    }

    var rootCert = issue('root', 'root', [
      {name: 'basicConstraints', cA: true},
      {name: 'keyUsage', keyCertSign: true, cRLSign: true}
    ]);
    var chain = [];
    var issuer = 'root';
    for(var i = 0; i < cas.length; ++i) {
      var subject = 'ca' + i;
      var bcExt = {name: 'basicConstraints', cA: true};
      if('pathLenConstraint' in cas[i]) {
        bcExt.pathLenConstraint = cas[i].pathLenConstraint;
      }
      var extensions = [bcExt];
      if(cas[i].keyUsage) {
        extensions.push({name: 'keyUsage', keyCertSign: true, cRLSign: true});
      }
      chain.unshift(issue(subject, issuer, extensions));
      issuer = subject;
    }
    chain.unshift(issue('leaf', issuer, []));

    return PKI.verifyCertificateChain(PKI.createCaStore([rootCert]), chain);
  }

  // creates a CA store with two CA certificates that have the same subject
  // but different keys, and a leaf certificate issued by each of them
  function createSameSubjectCaStore() {
    var keysA = {
      privateKey: PKI.privateKeyFromPem(_pem.privateKey),
      publicKey: PKI.publicKeyFromPem(_pem.publicKey)
    };
    var keysB = {
      privateKey: PKI.privateKeyFromPem(_pem_sha256.privateKey),
      publicKey: PKI.publicKeyFromPem(_pem_sha256.publicKey)
    };
    var subject = [{name: 'commonName', value: 'root'}];
    var rval = {subject: subject};
    rval.caA = createCertificate({
      publicKey: keysA.publicKey,
      signingKey: keysA.privateKey,
      serialNumber: '01',
      subject: subject,
      issuer: subject,
      isCA: true
    });
    rval.caB = createCertificate({
      publicKey: keysB.publicKey,
      signingKey: keysB.privateKey,
      serialNumber: '02',
      subject: subject,
      issuer: subject,
      isCA: true
    });
    rval.leafA = createCertificate({
      publicKey: keysA.publicKey,
      signingKey: keysA.privateKey,
      serialNumber: '03',
      subject: [{name: 'commonName', value: 'leaf A'}],
      issuer: subject,
      isCA: false
    });
    rval.leafB = createCertificate({
      publicKey: keysB.publicKey,
      signingKey: keysB.privateKey,
      serialNumber: '04',
      subject: [{name: 'commonName', value: 'leaf B'}],
      issuer: subject,
      isCA: false
    });
    rval.caStore = PKI.createCaStore([rval.caA, rval.caB]);
    return rval;
  }

  function createCertificate(options) {
    var publicKey = options.publicKey;
    var signingKey = options.signingKey;
    var subject = options.subject;
    var issuer = options.issuer;
    var isCA = options.isCA;
    var serialNumber = options.serialNumber || '01';
    var notBefore = options.notBefore || new Date();
    var notAfter;
    if(options.notAfter) {
      notAfter = options.notAfter;
    } else {
      notAfter = new Date(notBefore);
      notAfter.setFullYear(notAfter.getFullYear() + 1);
    }

    var cert = PKI.createCertificate();
    cert.publicKey = publicKey;
    cert.serialNumber = serialNumber;
    cert.validity.notBefore = notBefore;
    cert.validity.notAfter = notAfter;
    cert.setSubject(subject);
    cert.setIssuer(issuer);
    var extensions = options.extensions || [];
    if(isCA) {
      extensions.push({
        name: 'basicConstraints',
        cA: true
      });
    }
    extensions.push({
      name: 'keyUsage',
      keyCertSign: true,
      digitalSignature: true,
      nonRepudiation: true,
      keyEncipherment: true,
      dataEncipherment: true
    }, {
      name: 'extKeyUsage',
      serverAuth: true,
      clientAuth: true,
      codeSigning: true,
      emailProtection: true,
      timeStamping: true
    }, {
      name: 'nsCertType',
      client: true,
      server: true,
      email: true,
      objsign: true,
      sslCA: true,
      emailCA: true,
      objCA: true
    }, {
      name: 'subjectAltName',
      altNames: [{
        type: 6, // URI
        value: 'http://example.org/webid#me'
      }]
    }, {
      name: 'subjectKeyIdentifier'
    });
    // FIXME: add authorityKeyIdentifier extension
    cert.setExtensions(extensions);

    cert.sign(signingKey);

    return cert;
  }

  // creates a root CA, one certificate per given extensions list (each
  // issued by the previous one, the first by the root) and a leaf issued by
  // the last one, then verifies the chain
  function verifyBasicConstraintsChain(extensionsList, leafExtensions) {
    var keys = {
      privateKey: PKI.privateKeyFromPem(_pem.privateKey),
      publicKey: PKI.publicKeyFromPem(_pem.publicKey)
    };
    function issue(subject, issuer, serialNumber, extensions) {
      var cert = PKI.createCertificate();
      cert.publicKey = keys.publicKey;
      cert.serialNumber = '0' + serialNumber;
      cert.validity.notBefore = new Date();
      cert.validity.notAfter = new Date();
      cert.validity.notAfter.setFullYear(
        cert.validity.notBefore.getFullYear() + 1);
      cert.setSubject([{name: 'commonName', value: subject}]);
      cert.setIssuer([{name: 'commonName', value: issuer}]);
      cert.setExtensions(extensions);
      cert.sign(keys.privateKey, MD.sha256.create());
      // round-trip so that the parsed extensions are verified
      return PKI.certificateFromPem(PKI.certificateToPem(cert));
    }

    var rootCert = issue('root', 'root', 1, [
      {name: 'basicConstraints', cA: true},
      {name: 'keyUsage', keyCertSign: true}
    ]);
    var chain = [];
    var issuer = 'root';
    for(var i = 0; i < extensionsList.length; ++i) {
      var subject = 'cert' + i;
      chain.unshift(issue(subject, issuer, i + 2, extensionsList[i]));
      issuer = subject;
    }
    chain.unshift(issue('leaf', issuer, extensionsList.length + 2,
      leafExtensions || []));

    return PKI.verifyCertificateChain(PKI.createCaStore([rootCert]), chain);
  }
})();
