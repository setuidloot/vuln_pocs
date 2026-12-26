"""
drive.py - runs inside the emulated firmware root under the image's own
python3. Loads the shipped micomservice (a copy whose only change is the
DF_1_PIE bit cleared so glibc's dlopen() accepts it) and runs the shipped
Controller::init(). Up to 10.3.x, init() sets the Zerowatt model flag from
/proc/cmdline (mw_Get_IsSupportZerowatt). On builds that export
Controller::setIsSupportZerowattFlag(bool) the flag is set from the device
profile (battery.savingMethod == "extMicom") at service start; there the
driver calls that shipped setter with argv[3] ("1" or "0"), which writes the
same byte the profile path writes. It then calls the shipped luna handler
MicomcontrollerService::updateZerowattMicomFirmware with a message whose
payload is argv[2].

usage: python3 -I drive.py <micomservice copy> <json payload> [setter 0|1]
"""
import ctypes
import os
import sys

# The stand-in is preloaded here rather than in the outer shell, so that the
# helper container's own dynamic chroot binary never sees LD_PRELOAD.
if os.environ.get("LD_PRELOAD") != "/tmp/x/libhal_ucom.so":
    env = dict(os.environ, LD_PRELOAD="/tmp/x/libhal_ucom.so")
    os.execve(sys.executable, [sys.executable, "-I"] + sys.argv, env)

lib = ctypes.CDLL(sys.argv[1], mode=ctypes.RTLD_GLOBAL)
controller = ctypes.create_string_buffer(64)

init = getattr(lib, "_ZN10Controller4initEv")
init.restype = None
init()

if len(sys.argv) > 3:
    setter = getattr(lib, "_ZN10Controller24setIsSupportZerowattFlagEb")
    setter.restype = ctypes.c_void_p
    setter.argtypes = [ctypes.c_void_p, ctypes.c_bool]
    setter(ctypes.addressof(controller), sys.argv[3] == "1")
    print("Controller::setIsSupportZerowattFlag(%s)" % (sys.argv[3] == "1"))

handler = getattr(lib, "_ZN22MicomcontrollerService27updateZerowattMicomFirmwareER9LSMessage")
handler.restype = ctypes.c_int
handler.argtypes = [ctypes.c_void_p, ctypes.c_void_p]

payload = ctypes.create_string_buffer(sys.argv[2].encode())
message = (ctypes.c_void_p * 4)(ctypes.cast(payload, ctypes.c_void_p).value)
service = ctypes.create_string_buffer(256)   # the handler does not use `this`
rc = handler(ctypes.addressof(service), ctypes.addressof(message))
print("handler returned %d" % rc)
