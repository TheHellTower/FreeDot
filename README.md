# FreeDot

[![CodeFactor](https://www.codefactor.io/repository/github/thehelltower/FreeDot/badge)](https://www.codefactor.io/repository/github/thehelltower/FreeDot)

## 🎯 What is FreeDot?

**FreeDot** is an open-source, lightweight .NET obfuscation and protection tool that provides advanced code protection similar to the commercial solution ArmDot. Built entirely with **dnlib**, FreeDot implements (kind of) sophisticated obfuscation techniques to protect .NET applications from reverse engineering, piracy, and code theft.

FreeDot transforms your .NET code into a (not so) complex state machine with indirect method calls and encrypted strings, making static analysis extremely difficult while maintaining full runtime functionality.

---

## ⚠️ Disclaimer

This tool is intended for **legitimate software protection purposes only**. You are solely responsible for how you use this software.

**Do NOT use FreeDot to:**
- Hide malicious code or malware
- Bypass legitimate software licensing
- Evade security software
- Violate software licenses or copyrights

Always comply with applicable laws and respect intellectual property rights.

---

## ✨ Key Features

### 🔄 **CalliProxy Protection**
- **State Machine Transformation**: Converts methods into (not so) complex state machines
- **Indirect Method Calls**: Uses function pointers and `calli` instructions for all method invocations
- **No Direct Calls**: Eliminates direct method references, *breaking* (in a way) decompiler analysis
- **Per-Type Protection**: Each type gets its own protected method table

### 🔐 **String Encryption**
- **Runtime String Decryption**: All string literals are encrypted and reconstructed at runtime
- **Multiple Encryption Modes**: XOR-based encryption with random field references
- **No Plaintext Strings**: Eliminates `ldstr` instructions from metadata
- **Hardcoded XOR Patterns**: Uses both static values and RVA field references for encryption

### 🛡️ **Advanced Obfuscation**
- **Randomized Names**: All generated methods and fields use random GUID-style names
- **Control Flow Obfuscation**: Breaks linear code flow with while-loop state machines
- **Parameter Obfuscation**: Original parameters are hidden behind multiple indirection layers
- **Static Constructor Integration**: Protection initialization integrated into existing static constructors

### 🚀 **Technical Advantages**
- **Pure dnlib Implementation**: No external dependencies beyond dnlib
- **Zero Runtime Requirements**: No additional runtime libraries required
- **Full .NET Compatibility**: Works with .NET Framework and .NET Core
- **Preserves Functionality**: 100% (I wish) runtime compatibility with original code

---

## 📊 Preview

[View Video](https://i.imgur.com/Ig13JDC.mp4)
[![](https://i.imgur.com/Ig13JDC.gif)](https://i.imgur.com/Ig13JDC.mp4)

*Visual representation of how FreeDot transforms your code*

---

## 🔍 Example Transformation

### **Original Code:**
```csharp
public static void LogUser()
{
    Console.WriteLine(Encoding.UTF8.GetString(Convert.FromBase64String("SGVsbG8gezB9")), Environment.MachineName + "\\" + Environment.UserName);
}

public static void Log(string x)
{
    Console.WriteLine(x);
}

public static void Main(string[] args)
{
    Program.LogUser();
    Program.Log(string.Format("x64 System: {0}\nx64 Process: {1}", Environment.Is64BitOperatingSystem, Environment.Is64BitProcess));
    Console.ReadLine();
}
```

### **Protected with FreeDot:**
[![](https://i.imgur.com/Gg4r3oD.png)](https://i.imgur.com/Ig13JDC.mp4)

### **Key Changes:**
1. **Methods converted to state machines** with while-loop control flow
2. **All strings encrypted** with XOR operations
3. **Method calls replaced** with `calli` instructions through function pointers
4. **Randomized names** for all generated methods and fields

---

## 🧪 Testing Checklist

Before deploying protected applications, ensure:

- ✅ **Runtime Testing**: Test on both x86 and x64 systems
- ✅ **String Functionality**: Verify all UI text, messages, and resources display correctly
- ✅ **Method Invocation**: Ensure all protected methods execute without infinite loops
- ✅ **Exception Handling**: Test try-catch blocks and exception propagation
- ✅ **Reflection**: Validate reflection-based code still works correctly
- ✅ **Serialization**: Test XML/JSON serialization if used
- ✅ **Third-party Libraries**: Ensure compatibility with referenced assemblies
- ✅ **Performance**: Verify acceptable runtime performance impact
- ✅ **Debugging**: Test that debugging (if needed but I doubt it)  still functions appropriately

---

## 📢 Credits & Acknowledgments

- **[dnlib](https://github.com/0xd4d/dnlib)** - .NET Module/Assembly Reader/Writer Library
- **[ArmDot](https://www.softanics.com/armdot)** - Inspiration for *advanced* .NET protection techniques
- **The .NET Community** - For time to time improvement of .NET security tools \:)
- **Contributors** - Everyone who helps improve FreeDot

---

## 🌟 Why Choose FreeDot ?

- **💸 Cost-Effective**: Free and open-source alternative to expensive commercial protectors
- **🔧 Customizable**: Easily extendable with new protection modules
- **⚡ Lightweight**: Minimal performance overhead compared to heavy obfuscators
- **📦 Dependency-Free**: No external runtime requirements
- **🛡️ Production-Ready**: Suitable for commercial application protection

- **LET'S BE REAL**: DO NOT USE THIS BY ITSELF AND EXPECT TO HAVE AN UNCRACKABLE PROGRAM.

---

**FreeDot - (very) Professional-grade .NET protection, freely available.**

*Protect your intellectual property without breaking the bank.*