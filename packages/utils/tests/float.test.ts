import assert from "assert"
import { WitnessTester } from "circomkit"
import { circomkit } from "./common"

const BN254_PRIME = 21888242871839275222246405745257275088548364400416034343698204186575808495617n

describe("float", () => {
    describe("MSB", () => {
        let circuit: WitnessTester<["in"], ["out"]>

        it("Should throw when the number is negative", async () => {
            // Test values
            const inValues = [-1]

            const INPUT = {
                in: inValues
            }

            circuit = await circomkit.WitnessTester("MSB", {
                file: "float",
                template: "MSB",
                params: [2] // Assuming we're working within 2-bit numbers.
            })

            await circuit.expectFail(INPUT)
        })

        it("Should correctly find the most significant bit", async () => {
            // Test values
            const inValues = [1]
            const expectedOut = 0

            const INPUT = {
                in: inValues
            }

            const OUTPUT = {
                out: expectedOut
            }

            circuit = await circomkit.WitnessTester("MSB", {
                file: "float",
                template: "MSB",
                params: [2] // Assuming we're working within 2-bit numbers.
            })

            await circuit.expectPass(INPUT, OUTPUT)
        })

        it("Should refuse to compile with a bit size that allows aliasing (n >= 254)", async () => {
            await assert.rejects(
                circomkit.WitnessTester("MSB_254", {
                    file: "float",
                    template: "MSB",
                    params: [254]
                })
            )
        })
    })

    describe("Shift", () => {
        let circuit: WitnessTester<["dividend", "remainder"], ["outDividend", "outRemainder"]>

        // Test values
        const inValues = {
            dividend: 1,
            remainder: 1
        }

        const INPUT = {
            dividend: inValues.dividend,
            remainder: inValues.remainder
        }

        const OUTPUT = {
            outDividend: inValues.dividend,
            outRemainder: inValues.remainder * 2
        }

        before(async () => {
            circuit = await circomkit.WitnessTester("Shift", {
                file: "float",
                template: "Shift",
                params: [2] // Assuming we're working within 2-bit numbers.
            })
        })

        it("Should correctly bit-shifting a dividend and partial remainder", async () => {
            await circuit.expectPass(INPUT, OUTPUT)
        })
    })

    describe("IntegerDivision", () => {
        let circuit: WitnessTester<["a", "b"], ["c"]>

        it("Should throw when trying to perform division per zero [x, 0]", async () => {
            // Test values
            const inValues = {
                a: 10,
                b: 0
            }

            const INPUT = {
                a: inValues.a,
                b: inValues.b
            }

            circuit = await circomkit.WitnessTester("IntegerDivision", {
                file: "float",
                template: "IntegerDivision",
                params: [2] // Assuming we're working within 2-bit numbers.
            })

            await circuit.expectFail(INPUT)
        })

        it("Should throw when trying to perform division per negative number [x, -x]", async () => {
            // Test values
            const inValues = {
                a: 10,
                b: -10
            }

            const INPUT = {
                a: inValues.a,
                b: inValues.b
            }

            circuit = await circomkit.WitnessTester("IntegerDivision", {
                file: "float",
                template: "IntegerDivision",
                params: [2] // Assuming we're working within 2-bit numbers.
            })

            await circuit.expectFail(INPUT)
        })

        it("Should correctly perform the integer division [0, x]", async () => {
            // Test values
            const inValues = {
                a: 0,
                b: 1
            }
            const expectedOut = 0

            const INPUT = {
                a: inValues.a,
                b: inValues.b
            }

            const OUTPUT = {
                c: expectedOut
            }

            circuit = await circomkit.WitnessTester("IntegerDivision", {
                file: "float",
                template: "IntegerDivision",
                params: [2] // Assuming we're working within 2-bit numbers.
            })

            await circuit.expectPass(INPUT, OUTPUT)
        })

        it("Should correctly perform the integer division [x, y]", async () => {
            // Test values
            const inValues = {
                a: 10,
                b: 2
            }
            const expectedOut = 5

            const INPUT = {
                a: inValues.a,
                b: inValues.b
            }

            const OUTPUT = {
                c: expectedOut
            }

            circuit = await circomkit.WitnessTester("IntegerDivision", {
                file: "float",
                template: "IntegerDivision",
                params: [10] // Assuming we're working within 10-bit numbers.
            })
            await circuit.expectPass(INPUT, OUTPUT)
        })

        it("Should refuse to compile when n > 252", async () => {
            await assert.rejects(
                circomkit.WitnessTester("IntegerDivision_253", {
                    file: "float",
                    template: "IntegerDivision",
                    params: [253]
                })
            )
        })

        it("Should throw when divisor exceeds n bits [a, 2^n]", async () => {
            circuit = await circomkit.WitnessTester("IntegerDivision_4", {
                file: "float",
                template: "IntegerDivision",
                params: [4]
            })

            await circuit.expectFail({ a: 10, b: 16 })
        })
    })

    describe("ToFloat", () => {
        let circuit: WitnessTester<["in"], ["out"]>

        // Test values
        const inValues = 10
        const expectedOut = 1000 // 10.00

        const INPUT = {
            in: inValues
        }

        const OUTPUT = {
            out: expectedOut
        }

        before(async () => {
            circuit = await circomkit.WitnessTester("ToFloat", {
                file: "float",
                template: "ToFloat",
                params: [2] // Assuming we're working within the range of 2^2.
            })
        })

        it("Should correctly convert to float", async () => {
            await circuit.expectPass(INPUT, OUTPUT)
        })

        it("Should accept the largest allowed input (10^(75 - W))", async () => {
            await circuit.expectPass({ in: 10n ** 73n }, { out: 10n ** 75n })
        })

        it("Should throw when the input is larger than 10^(75 - W)", async () => {
            await circuit.expectFail({ in: 10n ** 73n + 1n })
        })

        it("Should throw on BN254 field wraparound input (p - 1)", async () => {
            await circuit.expectFail({ in: BN254_PRIME - 1n })
        })
    })

    describe("DivisionFromFloat", () => {
        let circuit: WitnessTester<["a", "b"], ["c"]>

        it("Should throw when trying to perform division per zero [x, 0]", async () => {
            // Test values
            const inValues = {
                a: 1,
                b: 0
            }

            const INPUT = {
                a: inValues.a,
                b: inValues.b
            }

            circuit = await circomkit.WitnessTester("DivisionFromFloat", {
                file: "float",
                template: "DivisionFromFloat",
                params: [2, 1] // W decimal digits, N Assuming we're working within 2-bit numbers.
            })

            await circuit.expectFail(INPUT)
        })

        it("Should throw when trying to perform division per negative number [x, -x]", async () => {
            // Test values
            const inValues = {
                a: 1,
                b: -1
            }

            const INPUT = {
                a: inValues.a,
                b: inValues.b
            }

            circuit = await circomkit.WitnessTester("DivisionFromFloat", {
                file: "float",
                template: "DivisionFromFloat",
                params: [2, 1] // W decimal digits, N Assuming we're working within 2-bit numbers.
            })

            await circuit.expectFail(INPUT)
        })

        it("Should correctly perform the integer division [0, x]", async () => {
            // Test values
            const inValues = {
                a: 0,
                b: 1
            }
            const expectedOut = 0

            const INPUT = {
                a: inValues.a,
                b: inValues.b
            }

            const OUTPUT = {
                c: expectedOut
            }

            circuit = await circomkit.WitnessTester("DivisionFromFloat", {
                file: "float",
                template: "DivisionFromFloat",
                params: [2, 1] // W decimal digits, N Assuming we're working within 2-bit numbers.
            })

            await circuit.expectPass(INPUT, OUTPUT)
        })

        it("Should correctly perform the integer division [x, y]", async () => {
            // Test values
            const inValues = {
                a: 10,
                b: 2
            }
            const expectedOut = 500

            const INPUT = {
                a: inValues.a,
                b: inValues.b
            }

            const OUTPUT = {
                c: expectedOut
            }

            circuit = await circomkit.WitnessTester("DivisionFromFloat", {
                file: "float",
                template: "DivisionFromFloat",
                params: [2, 31] // W decimal digits, N Assuming we're working within 32-bit numbers.
            })

            await circuit.expectPass(INPUT, OUTPUT)
        })

        it("Should throw on BN254 field wraparound numerator where a >= 2^252 and a * 10^W mod p < 2^n", async () => {
            // (99 * p + 17) / 100 >= 2^252 satisfies (a * 100) mod p == 17 < 2^31 and
            // would bypass unchecked LessEqThan(252); SafeLessEqThan(252) rejects it in R1CS.
            const wrapNumerator = (99n * BN254_PRIME + 17n) / 100n

            circuit = await circomkit.WitnessTester("DivisionFromFloat", {
                file: "float",
                template: "DivisionFromFloat",
                params: [2, 31]
            })

            await circuit.expectFail({ a: wrapNumerator, b: 1 })
        })

        describe("numerator bound (a <= 10^(75 - W))", () => {
            // With W = 74 the bound is 10, and n = 250 is wide enough for a * 10^W,
            // so only the bound check can reject a = 11.
            before(async () => {
                circuit = await circomkit.WitnessTester("DivisionFromFloat_74_250", {
                    file: "float",
                    template: "DivisionFromFloat",
                    params: [74, 250]
                })
            })

            it("Should accept a numerator equal to the bound", async () => {
                await circuit.expectPass({ a: 10, b: 1 }, { c: 10n ** 75n })
            })

            it("Should throw when the numerator is larger than the bound", async () => {
                await circuit.expectFail({ a: 11, b: 1 })
            })
        })
    })

    describe("DivisionFromNormal", () => {
        let circuit: WitnessTester<["a", "b"], ["c"]>

        it("Should throw when trying to perform division per zero [x, 0]", async () => {
            // Test values
            const inValues = {
                a: 1,
                b: 0
            }

            const INPUT = {
                a: inValues.a,
                b: inValues.b
            }

            circuit = await circomkit.WitnessTester("DivisionFromNormal", {
                file: "float",
                template: "DivisionFromNormal",
                params: [2, 1] // W decimal digits, N Assuming we're working within 2-bit numbers.
            })

            await circuit.expectFail(INPUT)
        })

        it("Should throw when trying to perform division per negative number [x, -x]", async () => {
            // Test values
            const inValues = {
                a: 1,
                b: -1
            }

            const INPUT = {
                a: inValues.a,
                b: inValues.b
            }

            circuit = await circomkit.WitnessTester("DivisionFromNormal", {
                file: "float",
                template: "DivisionFromNormal",
                params: [2, 1] // W decimal digits, N Assuming we're working within 2-bit numbers.
            })

            await circuit.expectFail(INPUT)
        })

        it("Should correctly perform the integer division [0, x]", async () => {
            // Test values
            const inValues = {
                a: 0,
                b: 1
            }
            const expectedOut = 0

            const INPUT = {
                a: inValues.a,
                b: inValues.b
            }

            const OUTPUT = {
                c: expectedOut
            }

            circuit = await circomkit.WitnessTester("DivisionFromNormal", {
                file: "float",
                template: "DivisionFromNormal",
                params: [2, 31] // W decimal digits, N Assuming we're working within 32-bit numbers.
            })

            await circuit.expectPass(INPUT, OUTPUT)
        })

        it("Should correctly perform the integer division [x, y]", async () => {
            // Test values
            const inValues = {
                a: 10,
                b: 2
            }
            const expectedOut = 500

            const INPUT = {
                a: inValues.a,
                b: inValues.b
            }

            const OUTPUT = {
                c: expectedOut
            }

            circuit = await circomkit.WitnessTester("DivisionFromNormal", {
                file: "float",
                template: "DivisionFromNormal",
                params: [2, 31] // W decimal digits, N Assuming we're working within 32-bit numbers.
            })

            await circuit.expectPass(INPUT, OUTPUT)
        })
    })

    describe("MultiplicationFromFloat", () => {
        let circuit: WitnessTester<["a", "b"], ["c"]>

        it("Should throw when trying to perform multiplication per negative number [-x, x]", async () => {
            // Test values
            const inValues = {
                a: -1,
                b: 1
            }

            const INPUT = {
                a: inValues.a,
                b: inValues.b
            }

            circuit = await circomkit.WitnessTester("MultiplicationFromFloat", {
                file: "float",
                template: "MultiplicationFromFloat",
                params: [2, 31] // W decimal digits, N Assuming we're working within 32-bit numbers.
            })

            await circuit.expectFail(INPUT)
        })

        it("Should correctly perform the multiplication from float [0, 0]", async () => {
            // Test values
            const inValues = {
                a: 0,
                b: 0
            }
            const expectedOut = 0

            const INPUT = {
                a: inValues.a,
                b: inValues.b
            }

            const OUTPUT = {
                c: expectedOut
            }

            circuit = await circomkit.WitnessTester("MultiplicationFromFloat", {
                file: "float",
                template: "MultiplicationFromFloat",
                params: [2, 31] // W decimal digits, N Assuming we're working within 32-bit numbers.
            })

            await circuit.expectPass(INPUT, OUTPUT)
        })

        it("Should correctly perform the multiplication from float [x, 0]", async () => {
            // Test values
            const inValues = {
                a: 1,
                b: 0
            }
            const expectedOut = 0

            const INPUT = {
                a: inValues.a,
                b: inValues.b
            }

            const OUTPUT = {
                c: expectedOut
            }

            circuit = await circomkit.WitnessTester("MultiplicationFromFloat", {
                file: "float",
                template: "MultiplicationFromFloat",
                params: [2, 31] // W decimal digits, N Assuming we're working within 32-bit numbers.
            })

            await circuit.expectPass(INPUT, OUTPUT)
        })

        it("Should correctly perform the multiplication from float [0, x]", async () => {
            // Test values
            const inValues = {
                a: 0,
                b: 1
            }
            const expectedOut = 0

            const INPUT = {
                a: inValues.a,
                b: inValues.b
            }

            const OUTPUT = {
                c: expectedOut
            }

            circuit = await circomkit.WitnessTester("MultiplicationFromFloat", {
                file: "float",
                template: "MultiplicationFromFloat",
                params: [2, 31] // W decimal digits, N Assuming we're working within 32-bit numbers.
            })

            await circuit.expectPass(INPUT, OUTPUT)
        })

        it("Should correctly perform the multiplication from float [x, y]", async () => {
            // Test values
            const inValues = {
                a: 10,
                b: 20
            }
            const expectedOut = 2

            const INPUT = {
                a: inValues.a,
                b: inValues.b
            }

            const OUTPUT = {
                c: expectedOut
            }

            circuit = await circomkit.WitnessTester("MultiplicationFromFloat", {
                file: "float",
                template: "MultiplicationFromFloat",
                params: [2, 31] // W decimal digits, N Assuming we're working within 32-bit numbers.
            })

            await circuit.expectPass(INPUT, OUTPUT)
        })

        it("Should throw when both inputs wrap around BN254 [p - 1, p - 1]", async () => {
            circuit = await circomkit.WitnessTester("MultiplicationFromFloat", {
                file: "float",
                template: "MultiplicationFromFloat",
                params: [2, 31]
            })

            await circuit.expectFail({ a: BN254_PRIME - 1n, b: BN254_PRIME - 1n })
        })

        it("Should throw when an input exceeds 126 bits [2^126, 1]", async () => {
            circuit = await circomkit.WitnessTester("MultiplicationFromFloat", {
                file: "float",
                template: "MultiplicationFromFloat",
                params: [2, 31]
            })

            await circuit.expectFail({ a: 1n << 126n, b: 1 })
        })
    })

    describe("MultiplicationFromNormal", () => {
        let circuit: WitnessTester<["a", "b"], ["c"]>

        it("Should throw when trying to perform multiplication per negative number [-x, x]", async () => {
            // Test values
            const inValues = {
                a: -1,
                b: 1
            }

            const INPUT = {
                a: inValues.a,
                b: inValues.b
            }

            circuit = await circomkit.WitnessTester("MultiplicationFromNormal", {
                file: "float",
                template: "MultiplicationFromNormal",
                params: [2, 31] // W decimal digits, N Assuming we're working within 32-bit numbers.
            })

            await circuit.expectFail(INPUT)
        })

        it("Should correctly perform the multiplication from float [0, 0]", async () => {
            // Test values
            const inValues = {
                a: 0,
                b: 0
            }
            const expectedOut = 0

            const INPUT = {
                a: inValues.a,
                b: inValues.b
            }

            const OUTPUT = {
                c: expectedOut
            }

            circuit = await circomkit.WitnessTester("MultiplicationFromNormal", {
                file: "float",
                template: "MultiplicationFromNormal",
                params: [2, 31] // W decimal digits, N Assuming we're working within 32-bit numbers.
            })

            await circuit.expectPass(INPUT, OUTPUT)
        })

        it("Should correctly perform the multiplication from float [x, 0]", async () => {
            // Test values
            const inValues = {
                a: 1,
                b: 0
            }
            const expectedOut = 0

            const INPUT = {
                a: inValues.a,
                b: inValues.b
            }

            const OUTPUT = {
                c: expectedOut
            }

            circuit = await circomkit.WitnessTester("MultiplicationFromNormal", {
                file: "float",
                template: "MultiplicationFromNormal",
                params: [2, 31] // W decimal digits, N Assuming we're working within 32-bit numbers.
            })

            await circuit.expectPass(INPUT, OUTPUT)
        })

        it("Should correctly perform the multiplication from float [0, x]", async () => {
            // Test values
            const inValues = {
                a: 0,
                b: 1
            }
            const expectedOut = 0

            const INPUT = {
                a: inValues.a,
                b: inValues.b
            }

            const OUTPUT = {
                c: expectedOut
            }

            circuit = await circomkit.WitnessTester("MultiplicationFromNormal", {
                file: "float",
                template: "MultiplicationFromNormal",
                params: [2, 31] // W decimal digits, N Assuming we're working within 32-bit numbers.
            })

            await circuit.expectPass(INPUT, OUTPUT)
        })

        it("Should correctly perform the multiplication from float [x, y]", async () => {
            // Test values
            const inValues = {
                a: 10,
                b: 20
            }
            const expectedOut = 20000

            const INPUT = {
                a: inValues.a,
                b: inValues.b
            }

            const OUTPUT = {
                c: expectedOut
            }

            circuit = await circomkit.WitnessTester("MultiplicationFromNormal", {
                file: "float",
                template: "MultiplicationFromNormal",
                params: [2, 31] // W decimal digits, N Assuming we're working within 32-bit numbers.
            })

            await circuit.expectPass(INPUT, OUTPUT)
        })
    })
})
