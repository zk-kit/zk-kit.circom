pragma circom 2.1.5;

include "bitify.circom";
include "comparators.circom";
include "safe-comparators.circom";
include "mux1.circom";

// Template to determine the most significant bit (MSB) of an input number.
template MSB(n) {
    // Num2Bits(n) only has a unique decomposition when 2^n is smaller than the
    // BN254 scalar field prime (n <= 253). Reject larger sizes at compile time
    // to prevent 254-bit field aliasing.
    assert(n > 0 && n <= 253);

    signal input in;
    signal output out;

    // Convert the number to its bit representation (enforces 0 <= in < 2^n in R1CS).
    var n2b[n];
    n2b = Num2Bits(n)(in);

    // Assign the MSB to the output.
    out <== n2b[n-1];
}

// Template for bit-shifting a dividend and partial remainder.
template Shift(n) {
    // Dividend.
    signal input dividend;
    // Remainder.
    signal input remainder;

    // Shifted dividend.
    signal output outDividend;
    // Partial remainder (updated).
    signal output outRemainder;

    // Determine the MSB of the dividend.
    var lmsb;
    lmsb = MSB(n)(dividend);

    // Shift the dividend.
    outDividend <== dividend - lmsb * 2 ** (n - 1);

    // Update the partial remainder.
    outRemainder <== remainder * 2 + lmsb;
}

// Template for performing integer division.
template IntegerDivision(n) {
    // Ensure n does not exceed the 252-bit comparator limit for BN254.
    assert(n > 0 && n <= 252);

    // Dividend.
    signal input a;
    // Divisor.
    signal input b;
    // Quotient.
    signal output c;

    // Constrain dividend 'a' and divisor 'b' to n bits directly in R1CS (0 <= a, b < 2^n).
    component rangeCheck[2];
    for (var i = 0; i < 2; i++) {
        rangeCheck[i] = Num2Bits(n);
    }
    rangeCheck[0].in <== a;
    rangeCheck[1].in <== b;

    // Constrain divisor 'b' to be non-zero directly in R1CS.
    signal isz <== IsZero()(b);
    isz === 0;

    // Prepare variables for division.
    var dividend = a;
    var remainder = 0;

    var bits[n];

    // Loop to perform division through bit-shifting and subtraction.
    for (var i = n - 1; i >= 0; i--) {
        // Shift 'dividend' and 'rem' and determine if 'b' can be subtracted from the new 'rem'.
        var shiftedDividend;
        var shiftedRem;

        (shiftedDividend, shiftedRem) = Shift(i + 1)(dividend, remainder);

        // Determine if 'b' <= 'rem'.
        var canSubtract;

        canSubtract = LessEqThan(n)([b, shiftedRem]);

        // Select 1 if 'b' can be subtracted (i.e., 'b' <= 'rem'), else select 0.
        var subtractBit;

        subtractBit = Mux1()([0, 1], canSubtract);

        // Subtract 'b' from 'rem' if possible, and set the corresponding bit in 'bits'.
        bits[i] = subtractBit;

        remainder = shiftedRem - b * subtractBit;

        // Prepare 'dividend' for the next iteration.
        dividend = shiftedDividend;
    }

    // Convert the bit array representing the quotient into a number.
    c <== Bits2Num(n)(bits);
}

// Converts an integer to its floating-point representation by multiplying it with 10^W.
template ToFloat(W) {
    // Assert W to ensure the result is within the range of 2^252.
    assert(W < 75);

    signal input in;

    signal output out;

    // Ensure 0 <= in <= 10^(75 - W) in R1CS so in * 10^W cannot overflow
    // and inputs >= 2^252 cannot wrap around unchecked LessEqThan(252).
    signal lt <== SafeLessEqThan(252)([in, 10 ** (75 - W)]);
    lt === 1;

    // Convert the integer to floating-point by multiplying with 10^W.
    out <== in * (10**W);
}

// Performs division on floating-point numbers represented with W decimal digits.
template DivisionFromFloat(W, n) {
    // Ensure W is within the valid range for floating-point representation.
    assert(W < 75);
    // Ensure n, the bit-width of inputs, is within a valid range.
    assert(n < 252);

     // Numerator.
    signal input a;
    // Denominator.
    signal input b;
    // Quotient.
    signal output c;

    // Ensure 0 <= a <= 10^(75 - W) in R1CS so a * 10^W cannot overflow
    // and inputs >= 2^252 cannot wrap around unchecked LessEqThan(252).
    signal lt <== SafeLessEqThan(252)([a, 10 ** (75 - W)]);
    lt === 1;

    // Use IntegerDivision for division operation.
    c <== IntegerDivision(n)(a * (10 ** W), b);
}

// Performs division on integers by first converting them to floating-point representation.
template DivisionFromNormal(W, n) {
     // Numerator.
    signal input a;
    // Denominator.
    signal input b;
    // Quotient.
    signal output c;

    // Convert input to float and perform division.
    c <== DivisionFromFloat(W, n)(ToFloat(W)(a), ToFloat(W)(b));
}

// Performs multiplication on floating-point numbers and converts the result back to integer form.
template MultiplicationFromFloat(W, n) {
    // Ensure W is within the valid range for floating-point representation.
    assert(W < 75);
    // Ensure n, the bit-width of inputs, is within a valid range.
    assert(n < 252);
    // Ensure scaling factor is within the range of 'n' bits.
    assert(10**W < 2**n);

    // Multiplicand.
    signal input a;
    // Multiplier.
    signal input b;
    // Product.
    signal output c;

    // Constrain both inputs 'a' and 'b' to 126 bits directly in R1CS so
    // 0 <= a, b < 2^126 and a * b < 2^252 < p without BN254 wraparound.
    component rangeCheck[2];
    for (var i = 0; i < 2; i++) {
        rangeCheck[i] = Num2Bits(126);
    }
    rangeCheck[0].in <== a;
    rangeCheck[1].in <== b;

    // Perform integer division after multiplication to adjust the result back to W decimal digits.
    c <== IntegerDivision(n)(a * b, 10 ** W);
}

// Performs multiplication on integers by first converting them to floating-point representation.
template MultiplicationFromNormal(W, n) {
    // Multiplicand.
    signal input a;
    // Multiplier.
    signal input b;
    // Product.
    signal output c;

    // Convert input to float and perform multiplication.
    c <== MultiplicationFromFloat(W, n)(ToFloat(W)(a), ToFloat(W)(b));
}
