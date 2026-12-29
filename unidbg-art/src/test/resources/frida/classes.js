// Classes of a DEX file, which has no application.
Java.perform(() => {
  Java.use("com.example.Provider").delete.implementation = function (...args) {
    return this.delete(...args) + 1000;
  };
  Java.use("com.example.Guest$Late").collect.implementation = function (text) {
    return "hooked " + this.collect(text.endsWith("!") ? text : text + "!");
  };
});
