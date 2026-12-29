// Hooks the library before its initializers run.
console.log("script runs");
Process.attachModuleObserver({
  onAdded(module) {
    if (!module.name.startsWith("libfrida_target.")) {
      return;
    }
    console.log("added " + module.name);
    Interceptor.attach(module.getExportByName("check"), {
      onEnter(args) {
        args[0] = ptr(100);
      }
    });
    Interceptor.attach(module.getExportByName("add"), {
      onEnter(args) {
        console.log("add " + args[0].toInt32() + " " + args[1].toInt32());
      },
      onLeave(result) {
        result.replace(result.toInt32() + 1000);
      }
    });
    Interceptor.replace(module.getExportByName("is_licensed"), new NativeCallback(key => key.readUtf8String() === "wrong" ? 1 : 0, "int", ["pointer"]));
  },
  onRemoved(module) {
    console.log("removed " + module.name);
  }
});
