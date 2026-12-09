# Latency tester 8K

This is a latency tester for USB input devices such as game controllers, mice and keyboards. It uses the [Cynthion](https://greatscottgadgets.com/cynthion/) tool and is capable of testing High Speed USB (8000 Hz) devices.

_(If you're looking for a cheaper alternative and don't need the High Speed capability, check out [this latency tester project](https://github.com/jfedor2/latency-tester). It runs on Rasbperry Pi Pico boards but is limited to Full Speed USB (1000 Hz). That repository's README also has some relevant background information on how all of this works and why we're testing it this way, so it's worth checking out.)_

It works by generating synthetic button presses via one of the Cynthion PMOD pins and observing the inputs the device sends over USB. Each test consists of 2048 samples, with the trigger times spread evenly across the polling period of the device. The test is controlled by a Python program running on a PC, but the timestamps of the trigger and response events are captured with hardware precision using the Cynthion. The PC side software only orchestrates the test and analyzes the results.

The Python program prints a simple average latency result, but for a better understanding of the data, import the generated JSON file into the [web UI](https://www.jfedor.org/latency-tester-8k/).

There are two variants of the latency tester, the **internal host** variant and the **external host** variant.

With the internal host variant, the Cynthion serves as the USB host for the device under test. This means that the test is more controlled and repeatable because the timing of USB traffic is dictated entirely by the Cynthion.

With the external host variant, some other machine acts as the USB host for the device under test and the Cynthion only listens on the bus. That machine can be the same PC that you're starting the test from, but it can also be a separate machine. This lets you test the behavior of the device in real life conditions.

## Wiring

Wire PMOD A pin 1 on the Cynthion to a pin on the device under test that is normally connected to a button.

Wire PMOD A GND on the Cynthion to ground on the device under test.

Plug a USB cable between the PC from which you will be running the tests to the Cynthion's CONTROL port.

Plug the device under test into the TARGET A port on the Cynthion.

Additionally, _for the external host variant only_, plug a USB cable between the host and the Cynthion's TARGET C port. This host can be the same PC as above or some other machine.

## Setup

The PC side tool, `latte`, runs on Windows, Mac and Linux. You can either use the pre-built binaries (Windows and Mac), the wheel file that you can install with `pip`, `pipx` or `uv`, or you can run it directly from a repository checkout if you install the required modules.

When using the wheel, on Mac and Linux you also have to install the `libusb` package.

The pre-built binaries and the wheel come with the gateware files bundled inside. When running it directly from a repository checkout, you will also need the \*.bit files.

Whichever path you choose you will find the files in the [latest release](https://github.com/jfedor2/latency-tester-8k/releases/latest/).

When you have the `latte` tool running, prepare the Cynthion by loading the chosen gateware onto it. If you load it with `latte configure`, it will only run that gateware until it's unplugged and you will need to load it again next time. If you load it with `latte flash`, it will be permanently stored in the Cynthion's flash, overwriting whatever was there previously.

If you're using the pre-built binaries or installed it using the wheel, you can choose between internal and external host gateware with `--internal-host` or `--external-host` option. If you want or need to provide your own \*.bit file, give the filename on the command line.

For example:
```
latte flash --internal-host
```
or
```
latte configure latency-internal-host.bit
```

## Running a test

Assuming everything is already set up properly, you run the default test with:
```
latte run
```

This prints a summary of the results and generates a JSON file. Check the output for any errors to make sure the test didn't run into any issues and import the JSON file into the [web UI](https://www.jfedor.org/latency-tester-8k/) for details.

For some technical background, rationale for why the test works the way it does and some information on how to interpret the results, see the [sister project's README](https://github.com/jfedor2/latency-tester).

There are many parameters you can change, run `latte run -h` to see them. If you plan on sharing the test results, using the defaults is a good idea.

With the `--capture` parameter you can save the raw data and analyze it again later with `latte analyze`.

By default the device under test operates at its maximum speed (Full Speed or High Speed), but a High Speed device can be forced into Full Speed with `--force-full-speed` (internal host variant only).

By default the device under test is power cycled before each test run, you can prevent this with `--no-power-cycle`.

You can test the button wiring by manually toggling the pin with `latte pin press` and `latte pin release`.

## Building

See the included GitHub workflows.

The web UI currently lives in the [latency-tester-8k](https://github.com/jfedor2/latency-tester/tree/latency-tester-8k) branch of the [latency-tester](https://github.com/jfedor2/latency-tester) repository.

## Limitations

* Low Speed devices aren't supported.

## Acknowledgements

* Built on top of the [Cynthion](https://github.com/greatscottgadgets/cynthion) USB analyzer gateware and the [LUNA](https://github.com/greatscottgadgets/luna) USB framework from Great Scott Gadgets.
* The internal host variant uses the [hurra-fpga](https://github.com/VoltCyclone/hurra-fpga) project.

## License

The gateware in this repository is licensed under the [BSD-3-Clause license](LICENSE-BSD-3-Clause).

The PC side software in this repository is licensed under the [MIT license](LICENSE-MIT).