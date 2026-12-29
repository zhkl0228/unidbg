// Hooks methods of a class before the library with it has run any code, and calls some.
Process.attachModuleObserver({
  onAdded(module) {
    if (module.name !== "libfrida_target.dylib") {
      return;
    }
    const level = ObjC.classes.FridaGreeter["+ level"];
    level.implementation = ObjC.implement(level, () => 5);

    Interceptor.attach(ObjC.classes.FridaGreeter["- greet:"].implementation, {
      onEnter(args) {
        console.log("-[" + new ObjC.Object(args[0]).$className + " " + ObjC.selectorAsString(args[1]) + "] " + new ObjC.Object(args[2]));
        args[2] = ObjC.classes.NSString.stringWithString_("Frida");
      },
      onLeave(result) {
        result.replace(new ObjC.Object(result).stringByAppendingString_("!"));
      }
    });
  }
});
