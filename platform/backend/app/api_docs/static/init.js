// A file rather than an inline script: the CSP is script-src 'self'.
SwaggerUIBundle({
  url: "/api/openapi.json",
  dom_id: "#swagger-ui",
  deepLinking: true,
  // The default validator badge is an image from validator.swagger.io, which
  // the CSP blocks and which would be told the address of this deployment.
  validatorUrl: null,
});
