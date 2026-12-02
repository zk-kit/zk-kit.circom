pragma circom 2.1.5;

include "bitify.circom";
include "comparators.circom";
include "mux1.circom";

// Template to determine the most significant bit (MSB) of an input number.
template MSB(n) {
    signal input in;
    signal output out;

    // Num2Bits(n) only has a unique decomposition when 2^n is smaller than the
    // BN254 scalar field prime (n <= 253). Reject larger sizes at compile time
    // to rule out aliasing.
    assert(n <= 253);

    // Ensure the input is less than 2^254 within the finite field for BN254.
    assert(in < (2 ** 254));

    // Convert the number to its bit representation.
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
    // Dividend.
    signal input a;
    // Divisor.
    signal input b;
    // Quotient.
    signal output c;

    // Constrain Dividend and Divisor to n bits.
    component range_check[2];
    for (var i = 0; i < 2; i++){ range_check[i] = Num2Bits(n);}
    range_check[0].in <== a;
    range_check[1].in <== b;

    // Ensure the divisor 'b' is not zero.
    var isz;

    isz = IsZero()(b);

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

    // Ensure the input multiplied by 10^W is less than 10^75 to prevent overflow.
    component lt = LessEqThan(252);
    lt.in[0] <== in;
    lt.in[1] <== 10 ** (75 - W);
    lt.out === 1;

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

    // Ensure the numerator 'a' is within the range of valid floating-point numbers.
    component lt = LessEqThan(252);
    lt.in[0] <== a;
    lt.in[1] <== 10 ** (75 - W);
    lt.out === 1;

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

    // Ensure both inputs 'a' and 'b' are within a valid range for multiplication.
    component range_check[2];
    for (var i = 0; i < 2; i++){ range_check[i] = Num2Bits(126);}
    range_check[0].in <== a;
    range_check[1].in <== b;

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
