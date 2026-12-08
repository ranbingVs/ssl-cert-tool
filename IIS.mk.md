cd E:\ssl
& "C:\Program Files\OpenSSL-Win64\bin\openssl.exe" pkcs12 -export `
  -out mk.meikeduo.site-iis.pfx `
  -inkey privkey.pem `
  -in fullchain.pem `
  -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1 `
  -passout pass:123456