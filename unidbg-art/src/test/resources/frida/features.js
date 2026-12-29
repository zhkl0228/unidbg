// What else a script does with classes. The guest has the number of failures then, in Guest.count.
let failures = 0;

function check(name, expected, run) {
  let actual;
  try {
    actual = run();
  } catch (e) {
    actual = e.stack;
  }
  if (actual !== expected) {
    failures++;
    console.log(name + ": expected " + expected + ", but was " + actual);
  }
}

Java.perform(() => {
  const Guest = Java.use("com.example.Guest");

  check("available", "16", () => Java.available && Java.androidVersion);
  check("context", "com.example.guest", () => Java.use("android.app.ActivityThread").currentApplication().getApplicationContext().getPackageName());
  check("object", "text7ab5", () => Guest.$new("text").join(7, Java.array("java.lang.String", ["a", "b"])));
  check("private field", "text19", () => {
    const guest = Guest.$new("text");
    guest.number.value = 9;
    return guest.join(1, []);
  });
  check("array", "1 2 3", () => {
    const numbers = Guest.sort(Java.array("int", [3, 1, 2]));
    return [0, 1, 2].map(i => numbers[i]).join(" ");
  });
  check("exception", "java.lang.IllegalStateException: no", () => {
    try {
      return Guest.fail("no");
    } catch (e) {
      return e.message;
    }
  });
  check("cast", "com.example.Guest", () => Java.cast(Guest.$new("text"), Java.use("java.lang.Object")).getClass().getName());
  check("choose", true, () => {
    const texts = [], guest = Guest.$new("chosen");
    Java.choose("com.example.Guest", { onMatch(instance) { texts.push(instance.text.value); }, onComplete() {} });
    return texts.includes(guest.text.value);
  });
  check("loaded classes", true, () => Java.enumerateLoadedClassesSync().includes("com.example.Guest"));
  check("methods", "sort", () => Java.enumerateMethods("com.example.Guest!*sort*")[0].classes[0].methods.join());
  check("new class", "made", () => Java.registerClass({
    name: "com.example.Made",
    implements: [Java.use("java.util.function.Supplier")],
    methods: {
      get() {
        return Java.use("java.lang.String").$new("made");
      }
    }
  }).$new().get().toString());

  check("constructor", "text!", () => {
    const constructor = Guest.$init.overload("java.lang.String");
    constructor.implementation = function (text) {
      this.$init(text + "!");
    };
    const text = Guest.$new("text").text.value;
    constructor.implementation = null;
    return text;
  });
  check("native method", "back 4, sum 7", () => {
    Guest.describe.implementation = function (text, numbers) {
      return this.describe(text, Java.array("int", [7]));
    };
    return Guest.describe("text", Java.array("int", [1]));
  });
  check("many arguments", "4.25 [1, 2]", () => {
    Guest.mix.implementation = function (...args) {
      return this.mix(...args) + args[1] + args[4];
    };
    return Guest.$new("text").callMix();
  });
  check("method of the system", "two 2", () => {
    const toString = Java.use("java.lang.StringBuilder").toString;
    toString.implementation = function () {
      return this.toString() === "2" ? "two" : this.toString();
    };
    const two = Java.use("java.lang.StringBuilder").$new("2").toString();
    toString.implementation = null;
    return two + " " + Java.use("java.lang.StringBuilder").$new("2").toString();
  });
  check("callers", "check callCheck", () => {
    let callers;
    Guest.check.implementation = function (text) {
      callers = Java.backtrace().frames.map(frame => frame.methodName).join(" ");
      return text;
    };
    Guest.callCheck("text");
    return callers;
  });
  check("restored", "checked text", () => {
    Guest.check.implementation = null;
    return Guest.callCheck("text");
  });

  Java.scheduleOnMainThread(() => {
    check("main thread", true, () => Java.isMainThread());
    Guest.count.value = failures;
  });
});
