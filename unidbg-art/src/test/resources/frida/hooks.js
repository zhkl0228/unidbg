// Replaces methods of the app before any of its code has run.
Java.perform(() => {
  const Guest = Java.use("com.example.Guest");
  Guest.add.implementation = function (hash, number) {
    return this.add(hash, number) + 1000;
  };
  Guest.check.implementation = function (text) {
    if (text === "secret") {
      throw Java.use("java.lang.IllegalStateException").$new("hooked");
    }
    return this.check(text + " by " + Java.use("java.lang.Thread").currentThread().getName());
  };
  Java.use("com.example.Guest$Late").collect.implementation = function (text) {
    return "hooked " + this.collect(text);
  };

  const App = Java.use("com.example.App");
  App.attachBaseContext.implementation = function (context) {
    this.attachBaseContext(context);
    this.state.value += " to " + context.getPackageName();
  };
});
