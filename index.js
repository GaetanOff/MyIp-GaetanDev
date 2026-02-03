export default {
  async fetch(request, env, ctx) {
    const cf = request.cf;
    const headers = request.headers;

    const safeHeaders = {};
    const forbiddenHeaders = ['cookie', 'authorization', 'cf-connecting-ip', 'x-real-ip'];
    
    for (const [key, value] of headers) {
      if (!forbiddenHeaders.includes(key.toLowerCase())) {
        safeHeaders[key] = value;
      }
    }

    const safeCF = { ...cf };
    const sensitiveCfFields = [
      'tlsClientRandom', 
      'tlsClientAuth', 
      'tlsExportedAuthenticator', 
      'tlsClientHelloLength', 
      'tlsClientCiphersSha1',
      'tlsClientExtensionsSha1',
      'tlsClientExtensionsSha1Le',
      'requestHeaderNames'
    ];
    sensitiveCfFields.forEach(field => delete safeCF[field]);

    const data = {
      meta: {
        timestamp: new Date().toISOString(),
        id: crypto.randomUUID(),
        method: request.method,
        url: request.url, 
        redirect: request.redirect,
        fetcher: request.fetcher, 
      },

      ip: headers.get("cf-connecting-ip"),

      cf_details: safeCF,

      headers: safeHeaders
    };

    return new Response(JSON.stringify(data, null, 2), {
      headers: {
        "content-type": "application/json;charset=UTF-8",
        "Access-Control-Allow-Origin": "*",
        "Cache-Control": "no-store", 
      },
    });
  },
};
